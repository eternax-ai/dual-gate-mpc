// SPDX-License-Identifier: Unlicense
pragma solidity ^0.8.28;

/**
 * @title  CustodyGate — Dual-Gate MPC Custody Enforcement (Gate 2)
 * @notice Gate 1 (member authentication) is provided by the surrounding
 *         signature / consensus layer (e.g. SLH-DSA-authenticated txs). This
 *         contract checks msg.sender membership and enforces Gate 2:
 *         hash-committed opening verification + Lagrange reconstruction over
 *         the secp256k1 scalar field.
 */
contract CustodyGate {
    // secp256k1 scalar field order
    uint256 private constant P =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    // EVM modexp precompile address
    address private constant MODEXP = address(0x05);

    // ── Storage ────────────────────────────────────────────────────────────

    struct Policy {
        address admin;
        address[] members;
        uint256 threshold;
        bytes32 setupRoot;
        uint64  numSlots;
        bool    active;
    }

    struct PendingContribution {
        uint32  memberIndex;   // 1-indexed (Shamir evaluation point)
        uint256 evalShare;
        bytes32 messageHash;
    }

    /// The contract balance is shared across policies, so an unrestricted
    /// registrar could authorize a payout against another policy's funds.
    address public immutable owner;

    uint64 public nextPolicyId;

    // policyId => Policy
    mapping(uint64 => Policy) public policies;
    // policyId => flat commitment array [slot * n + memberIdx]
    mapping(uint64 => bytes32[]) internal _commitments;
    // policyId => coeffId => consumed
    mapping(uint64 => mapping(uint64 => bool)) public consumed;
    // policyId => coeffId => PendingContribution[]
    mapping(uint64 => mapping(uint64 => PendingContribution[])) internal _pending;
    // policyId => coeffId => memberIndex => already contributed
    mapping(uint64 => mapping(uint64 => mapping(uint32 => bool))) internal _contributed;
    // policyId => coeffId => messageHash (set by first contribution)
    mapping(uint64 => mapping(uint64 => bytes32)) internal _opMessage;
    // policyId => coeffId => withdraw already paid out
    mapping(uint64 => mapping(uint64 => bool)) public executed;

    // ── Events ─────────────────────────────────────────────────────────────

    event PolicyRegistered(
        uint64 indexed policyId,
        address admin,
        uint256 threshold,
        uint256 memberCount,
        bytes32 setupRoot
    );

    event ContributionAccepted(
        uint64 indexed policyId,
        uint64 indexed coeffId,
        uint32 memberIndex,
        uint256 acceptedCount,
        uint256 threshold
    );

    event CustodyAuthorized(
        uint64 indexed policyId,
        uint64 indexed coeffId,
        uint256 sigma,
        bytes32 messageHash
    );

    event WithdrawExecuted(
        uint64 indexed policyId,
        uint64 indexed coeffId,
        address to,
        uint256 amount
    );

    // ── Errors ─────────────────────────────────────────────────────────────

    error NotAdmin();
    error PolicyNotActive();
    error NotMember();
    error CoeffIdConsumed();
    error CoeffIdOutOfRange();
    error AlreadyContributed();
    error CommitmentMismatch();
    error SetupRootMismatch();
    error AffineCheckFailed();
    error MessageMismatch();
    error BelowThreshold();
    error NotAuthorized();
    error AlreadyExecuted();
    error BadWithdrawMessage();
    error TransferFailed();

    // ── Construction ───────────────────────────────────────────────────────

    constructor() {
        owner = msg.sender;
    }

    // ── Funding ────────────────────────────────────────────────────────────

    receive() external payable {}

    /**
     * @notice Canonical message hash for a custody withdraw operation.
     *         Must match the browser: SHA256("custody-withdraw-v1" || to || amount).
     */
    function withdrawMessageHash(address to, uint256 amount) public pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes("custody-withdraw-v1"), to, amount));
    }

    /**
     * @notice Pay out after Gate 2 authorization. `to` and `amount` must match the
     *         messageHash that members contributed under.
     */
    function executeWithdraw(
        uint64 policyId,
        uint64 coeffId,
        address payable to,
        uint256 amount
    ) external {
        if (!consumed[policyId][coeffId]) revert NotAuthorized();
        if (executed[policyId][coeffId]) revert AlreadyExecuted();
        if (_opMessage[policyId][coeffId] != withdrawMessageHash(to, amount)) {
            revert BadWithdrawMessage();
        }
        executed[policyId][coeffId] = true;
        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit WithdrawExecuted(policyId, coeffId, to, amount);
    }

    /**
     * @notice Register a new custody policy.
     * @param members     EVM addresses (H160) of custody members, in order.
     *                    members[0] is member index 1, etc.
     * @param threshold   Minimum quorum size (t in t-of-n).
     * @param setupRoot   SHA256 binding root over all per-member per-slot
     *                    hash commitments (from the JRSS ceremony). Recomputed
     *                    from `commitments` and rejected on mismatch, so the
     *                    root registered on chain always binds the stored
     *                    commitments.
     * @param commitments Flat array of per-slot per-member commitments:
     *                    commitments[slot * n + memberIdx] for memberIdx 0-based.
     * @param numSlots    Number of coefficient slots (batch size).
     */
    function registerPolicy(
        address[] calldata members,
        uint256 threshold,
        bytes32 setupRoot,
        bytes32[] calldata commitments,
        uint64 numSlots
    ) external returns (uint64 policyId) {
        if (msg.sender != owner) revert NotAdmin();
        require(members.length > 0, "empty members");
        require(threshold > 0 && threshold <= members.length, "bad threshold");
        require(commitments.length == uint256(numSlots) * members.length, "commitment length");
        if (_setupRootOf(commitments, members.length, numSlots) != setupRoot) {
            revert SetupRootMismatch();
        }

        policyId = nextPolicyId++;
        Policy storage pol = policies[policyId];
        pol.admin = msg.sender;
        pol.threshold = threshold;
        pol.setupRoot = setupRoot;
        pol.numSlots = numSlots;
        pol.active = true;
        for (uint256 i = 0; i < members.length; i++) {
            pol.members.push(members[i]);
        }
        // Store commitments
        bytes32[] storage dest = _commitments[policyId];
        for (uint256 i = 0; i < commitments.length; i++) {
            dest.push(commitments[i]);
        }

        emit PolicyRegistered(policyId, msg.sender, threshold, members.length, setupRoot);
    }

    // ── Member: submit contribution ────────────────────────────────────────

    /**
     * @notice Submit a custody contribution for a pending operation.
     *         Gate 1 is satisfied by consensus (msg.sender proved SLH-DSA
     *         key ownership). This function enforces Gate 2.
     * @param policyId    The custody policy.
     * @param coeffId     Coefficient slot to consume.
     * @param messageHash Hash of the custody operation message.
     * @param evalShare   Affine evaluation share: [k1]_i * x + [k2]_i.
     * @param k1Share     Revealed k1 slot share (PQ-clean hash-committed opening).
     * @param k2Share     Revealed k2 slot share.
     */
    function submitContribution(
        uint64 policyId,
        uint64 coeffId,
        bytes32 messageHash,
        uint256 evalShare,
        uint256 k1Share,
        uint256 k2Share
    ) external {
        Policy storage pol = policies[policyId];
        if (!pol.active) revert PolicyNotActive();
        if (consumed[policyId][coeffId]) revert CoeffIdConsumed();
        if (coeffId >= pol.numSlots) revert CoeffIdOutOfRange();

        // Gate 1: msg.sender must be a registered member
        uint32 memberIndex = _findMember(pol, msg.sender);
        if (memberIndex == 0) revert NotMember();
        if (_contributed[policyId][coeffId][memberIndex]) revert AlreadyContributed();

        // Message consistency: first contributor sets the message; others must match
        if (_pending[policyId][coeffId].length == 0) {
            _opMessage[policyId][coeffId] = messageHash;
        } else {
            if (_opMessage[policyId][coeffId] != messageHash) revert MessageMismatch();
        }

        // Gate 2a: hash-committed opening check
        // Recompute: SHA256("custody-share-commit" || coeffId(BE8) || memberIndex(BE4) || k1(32B) || k2(32B))
        bytes32 recomputed = _commitShareHash(coeffId, memberIndex, k1Share, k2Share);
        uint256 commitIdx = uint256(coeffId) * pol.members.length + uint256(memberIndex - 1);
        if (recomputed != _commitments[policyId][commitIdx]) revert CommitmentMismatch();

        // Gate 2b: affine consistency — evalShare == k1Share * x + k2Share (mod P)
        uint256 x = _deriveX(messageHash, coeffId);
        uint256 expected = addmod(mulmod(k1Share, x, P), k2Share, P);
        if (evalShare != expected) revert AffineCheckFailed();

        // Accept
        _contributed[policyId][coeffId][memberIndex] = true;
        _pending[policyId][coeffId].push(PendingContribution({
            memberIndex: memberIndex,
            evalShare: evalShare,
            messageHash: messageHash
        }));

        uint256 count = _pending[policyId][coeffId].length;
        emit ContributionAccepted(policyId, coeffId, memberIndex, count, pol.threshold);

        // Auto-authorize when threshold is reached
        if (count >= pol.threshold) {
            _authorize(policyId, coeffId);
        }
    }

    // ── Explicit authorize (if auto-authorize didn't fire) ─────────────────

    function authorize(uint64 policyId, uint64 coeffId) external {
        Policy storage pol = policies[policyId];
        if (!pol.active) revert PolicyNotActive();
        if (consumed[policyId][coeffId]) revert CoeffIdConsumed();
        if (_pending[policyId][coeffId].length < pol.threshold) revert BelowThreshold();
        _authorize(policyId, coeffId);
    }

    // ── View helpers ───────────────────────────────────────────────────────

    function getPolicyMembers(uint64 policyId) external view returns (address[] memory) {
        return policies[policyId].members;
    }

    function getCommitments(uint64 policyId) external view returns (bytes32[] memory) {
        return _commitments[policyId];
    }

    function getPendingCount(uint64 policyId, uint64 coeffId) external view returns (uint256) {
        return _pending[policyId][coeffId].length;
    }

    function getPendingContributions(uint64 policyId, uint64 coeffId)
        external view returns (PendingContribution[] memory)
    {
        return _pending[policyId][coeffId];
    }

    // ── Internals ──────────────────────────────────────────────────────────

    function _authorize(uint64 policyId, uint64 coeffId) internal {
        PendingContribution[] storage contribs = _pending[policyId][coeffId];
        uint256 count = contribs.length;

        // Lagrange interpolation at x=0
        uint256[] memory indices = new uint256[](count);
        uint256[] memory values = new uint256[](count);
        for (uint256 i = 0; i < count; i++) {
            indices[i] = uint256(contribs[i].memberIndex);
            values[i] = contribs[i].evalShare;
        }
        uint256 sigma = _lagrangeInterpolateAtZero(indices, values);
        bytes32 messageHash = contribs[0].messageHash;

        // Consume
        consumed[policyId][coeffId] = true;

        emit CustodyAuthorized(policyId, coeffId, sigma, messageHash);
    }

    /**
     * @dev Find 1-indexed member index for an address, or 0 if not found.
     */
    function _findMember(Policy storage pol, address addr) internal view returns (uint32) {
        for (uint256 i = 0; i < pol.members.length; i++) {
            if (pol.members[i] == addr) {
                return uint32(i + 1);
            }
        }
        return 0;
    }

    /**
     * @dev SHA256("custody-share-commit" || coeffId(BE8) || memberIndex(BE4) || k1(32B) || k2(32B))
     */
    function _commitShareHash(
        uint64 coeffId,
        uint32 memberIndex,
        uint256 k1Share,
        uint256 k2Share
    ) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(
            bytes("custody-share-commit"),
            _uint64BE(coeffId),
            _uint32BE(memberIndex),
            _uint256BE(k1Share),
            _uint256BE(k2Share)
        ));
    }

    /**
     * @dev SHA256("custody-setuproot" || for each slot:
     *      coeffId(BE8) || c_{1,slot} || ... || c_{n,slot})
     *
     *      Matches computeSetupRoot in ts/protocol.ts and compute_setuproot in
     *      src/protocol.rs. `commitments` is slot-major: [slot * n + memberIdx].
     */
    function _setupRootOf(
        bytes32[] calldata commitments,
        uint256 memberCount,
        uint64 numSlots
    ) internal pure returns (bytes32) {
        bytes memory buf = bytes("custody-setuproot");
        for (uint64 slot = 0; slot < numSlots; slot++) {
            buf = abi.encodePacked(buf, _uint64BE(slot));
            for (uint256 m = 0; m < memberCount; m++) {
                buf = abi.encodePacked(buf, commitments[uint256(slot) * memberCount + m]);
            }
        }
        return sha256(buf);
    }

    /**
     * @dev Derive the common affine scalar x.
     *      H("custody-affine-x", messageHash(32B) || coeffId(BE8)) mod P.
     *
     *      Matches the Rust hash_to_field: SHA256(len(domain) || domain || data).
     */
    function _deriveX(bytes32 messageHash, uint64 coeffId) internal pure returns (uint256) {
        bytes memory domain = bytes("custody-affine-x");
        bytes32 h = sha256(abi.encodePacked(
            _uint32BE(uint32(domain.length)),
            domain,
            messageHash,
            _uint64BE(coeffId)
        ));
        return uint256(h) % P;
    }

    /**
     * @dev Lagrange interpolation at x=0 over secp256k1 Fr.
     *      indices are 1-indexed member identifiers.
     */
    function _lagrangeInterpolateAtZero(
        uint256[] memory indices,
        uint256[] memory values
    ) internal view returns (uint256 result) {
        uint256 t = indices.length;
        result = 0;
        for (uint256 i = 0; i < t; i++) {
            uint256 num = 1;
            uint256 den = 1;
            for (uint256 j = 0; j < t; j++) {
                if (i == j) continue;
                // num *= indices[j]
                num = mulmod(num, indices[j], P);
                // den *= (indices[j] - indices[i])
                uint256 diff = addmod(indices[j], P - indices[i], P);
                den = mulmod(den, diff, P);
            }
            // basis = num / den
            uint256 basis = mulmod(num, _modInverse(den), P);
            // result += values[i] * basis
            result = addmod(result, mulmod(values[i], basis, P), P);
        }
    }

    /**
     * @dev Modular inverse via the EVM modexp precompile (Fermat: a^(P-2) mod P).
     */
    function _modInverse(uint256 a) internal view returns (uint256 result) {
        // modexp precompile: input = Bsize || Esize || Msize || B || E || M
        uint256 exp = P - 2;
        bytes memory input = abi.encodePacked(
            uint256(32),  // Bsize
            uint256(32),  // Esize
            uint256(32),  // Msize
            a,            // B (base)
            exp,          // E (exponent)
            P             // M (modulus)
        );
        (bool ok, bytes memory out) = MODEXP.staticcall(input);
        require(ok, "modexp failed");
        result = abi.decode(out, (uint256));
    }

    // ── Encoding helpers ───────────────────────────────────────────────────

    function _uint64BE(uint64 v) internal pure returns (bytes8) {
        return bytes8(v);
    }

    function _uint32BE(uint32 v) internal pure returns (bytes4) {
        return bytes4(v);
    }

    function _uint256BE(uint256 v) internal pure returns (bytes32) {
        return bytes32(v);
    }
}
