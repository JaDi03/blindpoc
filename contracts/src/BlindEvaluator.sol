// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IAgenticCommerce} from "./interfaces/IAgenticCommerce.sol";

/// @title BlindEvaluator
/// @notice ERC-8183 evaluator that settles a job once a strict majority of signer slots report
/// the same verdict, either by direct call or by EIP-712 signature.
/// @dev Signer slots and threshold are fixed at deployment, while an admin can rotate a slot's
/// signer and payout address after `rotationDelay`. The threshold must be a strict majority of
/// `signerCount`, and each slot may vote at most once per job, so two different verdicts can
/// never both reach the threshold even across rotations.
contract BlindEvaluator is EIP712 {
    struct SignedVerdict {
        uint256 jobId;
        bytes32 deliverable;
        bytes32 descriptionHash;
        bool pass;
        bytes32 verdictHash;
    }

    struct SignedHandover {
        uint256 jobId;
        bytes32 suiDigest;
    }

    struct PendingRotation {
        uint256 slot;
        address oldSigner;
        address newSigner;
        address newPayout;
        bytes32 attestationDigest;
        uint256 executableAt;
    }

    /// @notice Largest signer set accepted.
    uint256 public constant MAX_SIGNERS = 16;

    /// @notice Time a funded job may wait for its deliverable before anyone can reject it.
    uint256 public constant SUBMIT_GRACE = 10 minutes;

    /// @notice Shortest timelock allowed for signer rotation.
    uint256 public constant MIN_ROTATION_DELAY = 10 minutes;

    /// @notice Longest timelock allowed for signer rotation.
    uint256 public constant MAX_ROTATION_DELAY = 7 days;

    /// @notice Reason recorded when a job is rejected for having no deliverable.
    bytes32 public constant NO_DELIVERABLE = keccak256("blindpoc.no-deliverable");

    /// @notice EIP-712 typehash for signed verdicts.
    bytes32 public constant VERDICT_TYPEHASH = keccak256(
        "Verdict(uint256 jobId,bytes32 deliverable,bytes32 descriptionHash,bool pass,bytes32 verdictHash)"
    );

    /// @notice EIP-712 typehash for signed handover records.
    bytes32 public constant HANDOVER_TYPEHASH =
        keccak256("Handover(uint256 jobId,bytes32 suiDigest)");

    /// @notice Escrow whose jobs this contract evaluates.
    IAgenticCommerce public immutable escrow;

    /// @notice Matching votes needed to settle a job.
    uint256 public immutable threshold;

    /// @notice Number of signer slots.
    uint256 public immutable signerCount;

    /// @notice Address authorized to propose and cancel signer rotations.
    address public immutable admin;

    /// @notice Timelock duration between proposing and applying a signer rotation.
    uint256 public immutable rotationDelay;

    /// @notice Slot index (`1..signerCount`) of an active signer, or `0` if not a signer.
    mapping(address account => uint256) public signerSlot;

    /// @notice Current signer assigned to each slot (`1..signerCount`).
    mapping(uint256 slot => address) public slotSigner;

    /// @notice Current payout address associated with each slot (`1..signerCount`).
    mapping(uint256 slot => address) public slotPayout;

    /// @notice Currently queued signer rotation, or empty (`slot == 0`) when none is pending.
    PendingRotation public pendingRotation;

    /// @notice Whether a slot already cast a vote on a job.
    mapping(uint256 jobId => mapping(uint256 slot => bool)) public slotHasVoted;

    /// @notice Whether a signer address already voted on a job.
    mapping(uint256 jobId => mapping(address signer => bool)) public hasVoted;

    /// @notice Votes per job for each (pass, verdictHash) pair.
    mapping(uint256 jobId => mapping(bytes32 verdictKey => uint256)) public votes;

    /// @notice Winning `(pass, verdictHash)` key once a job reaches `threshold`, or `0` otherwise.
    mapping(uint256 jobId => bytes32) public settledKey;

    /// @notice Payout addresses captured at vote time for each `(jobId, verdictKey)`.
    mapping(uint256 jobId => mapping(bytes32 verdictKey => address[])) private _payoutsByKey;

    /// @notice Anti-replay registry for `(jobId, signer, suiDigest)` handovers.
    mapping(bytes32 handoverKey => bool) public handoverRecorded;

    event VoteCast(uint256 indexed jobId, address indexed signer, bool pass, bytes32 verdictHash);
    event Verdict(uint256 indexed jobId, bool pass, bytes32 verdictHash);
    event AccessHandedOver(uint256 indexed jobId, address indexed signer, bytes32 suiDigest);
    event RotationProposed(
        uint256 indexed slot,
        address indexed oldSigner,
        address indexed newSigner,
        address newPayout,
        bytes32 attestationDigest,
        uint256 executableAt
    );
    event RotationCancelled(
        uint256 indexed slot, address indexed oldSigner, address indexed newSigner
    );
    event RotationApplied(
        uint256 indexed slot,
        address indexed oldSigner,
        address indexed newSigner,
        address newPayout,
        bytes32 attestationDigest
    );

    error ZeroAddress();
    error InvalidSignerSet();
    error InvalidThreshold();
    error InvalidDelay();
    error NotAdmin();
    error NotSigner();
    error NotEvaluator();
    error WrongStatus();
    error AlreadyVoted();
    error EmptyVerdict();
    error GraceNotOver();
    error RotationPending();
    error NoPendingRotation();
    error RotationNotReady();
    error InvalidRotation();
    error AlreadySigner();
    error EmptyAttestation();
    error DeliverableMismatch();
    error DescriptionHashMismatch();
    error EmptyDigest();
    error AlreadyRecorded();

    constructor(
        IAgenticCommerce escrow_,
        address[] memory signers,
        address[] memory payouts,
        uint256 threshold_,
        address admin_,
        uint256 rotationDelay_
    ) EIP712("BlindEvaluator", "2") {
        if (address(escrow_) == address(0) || admin_ == address(0)) {
            revert ZeroAddress();
        }
        if (rotationDelay_ < MIN_ROTATION_DELAY || rotationDelay_ > MAX_ROTATION_DELAY) {
            revert InvalidDelay();
        }
        uint256 count = signers.length;
        if (count == 0 || count > MAX_SIGNERS || payouts.length != count) {
            revert InvalidSignerSet();
        }
        if (threshold_ == 0 || threshold_ > count || threshold_ * 2 <= count) {
            revert InvalidThreshold();
        }
        for (uint256 i = 0; i < count; ++i) {
            address signer = signers[i];
            address payout = payouts[i];
            if (signer == address(0) || payout == address(0) || signerSlot[signer] != 0) {
                revert InvalidSignerSet();
            }
            uint256 slot = i + 1;
            signerSlot[signer] = slot;
            slotSigner[slot] = signer;
            slotPayout[slot] = payout;
        }
        escrow = escrow_;
        threshold = threshold_;
        signerCount = count;
        admin = admin_;
        rotationDelay = rotationDelay_;
    }

    /// @notice Returns whether `account` is currently an active signer.
    function isSigner(address account) external view returns (bool) {
        return signerSlot[account] != 0;
    }

    /// @notice Returns the payout address currently associated with an active `signer`.
    function payoutOf(address signer) external view returns (address) {
        uint256 slot = signerSlot[signer];
        return slot == 0 ? address(0) : slotPayout[slot];
    }

    /// @notice Returns the EIP-712 domain separator for the current chain and contract address.
    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    /// @notice Computes the EIP-712 struct hash for a verdict.
    function verdictStructHash(SignedVerdict calldata verdict) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                VERDICT_TYPEHASH,
                verdict.jobId,
                verdict.deliverable,
                verdict.descriptionHash,
                verdict.pass,
                verdict.verdictHash
            )
        );
    }

    /// @notice Computes the EIP-712 digest to sign for a verdict.
    function verdictDigest(SignedVerdict calldata verdict) public view returns (bytes32) {
        return _hashTypedDataV4(verdictStructHash(verdict));
    }

    /// @notice Computes the EIP-712 struct hash for a handover record.
    function handoverStructHash(SignedHandover calldata handover) public pure returns (bytes32) {
        return keccak256(abi.encode(HANDOVER_TYPEHASH, handover.jobId, handover.suiDigest));
    }

    /// @notice Computes the EIP-712 digest to sign for a handover record.
    function handoverDigest(SignedHandover calldata handover) public view returns (bytes32) {
        return _hashTypedDataV4(handoverStructHash(handover));
    }

    /// @notice Returns the payout addresses of the signers whose matching votes settled `jobId`.
    function majorityPayouts(uint256 jobId) external view returns (address[] memory) {
        bytes32 key = settledKey[jobId];
        if (key == bytes32(0)) return new address[](0);
        return _payoutsByKey[jobId][key];
    }

    /// @notice Records a direct signer's verdict and settles the job when a majority agrees.
    /// @param pass True when the exploit broke a promise of the bounty's rules.
    /// @param verdictHash Hash of the public verdict file; it becomes the settlement reason.
    function vote(uint256 jobId, bool pass, bytes32 verdictHash) external {
        uint256 slot = signerSlot[msg.sender];
        if (slot == 0) revert NotSigner();
        if (verdictHash == bytes32(0)) revert EmptyVerdict();
        IAgenticCommerce.Job memory job = escrow.getJob(jobId);
        if (job.evaluator != address(this)) revert NotEvaluator();
        if (job.status != IAgenticCommerce.JobStatus.Submitted) revert WrongStatus();

        _recordVote(msg.sender, slot, jobId, pass, verdictHash);
    }

    /// @notice Records a verdict signed via EIP-712 by an active signer; anyone may relay it.
    function voteBySig(SignedVerdict calldata verdict, bytes calldata signature) external {
        address signer = ECDSA.recoverCalldata(verdictDigest(verdict), signature);
        uint256 slot = signerSlot[signer];
        if (slot == 0) revert NotSigner();
        if (verdict.verdictHash == bytes32(0)) revert EmptyVerdict();

        IAgenticCommerce.Job memory job = escrow.getJob(verdict.jobId);
        if (job.evaluator != address(this)) revert NotEvaluator();
        if (job.status != IAgenticCommerce.JobStatus.Submitted) revert WrongStatus();
        if (job.deliverable != verdict.deliverable) revert DeliverableMismatch();
        if (keccak256(bytes(job.description)) != verdict.descriptionHash) {
            revert DescriptionHashMismatch();
        }

        _recordVote(signer, slot, verdict.jobId, verdict.pass, verdict.verdictHash);
    }

    /// @notice Rejects a funded job whose provider never submitted, freeing its escrow.
    /// @dev Objective rule, so anyone may call it; no vote is needed. It applies to every job
    /// that names this contract as evaluator, including jobs not opened through a BountyPool.
    function rejectUnsubmitted(uint256 jobId) external {
        IAgenticCommerce.Job memory job = escrow.getJob(jobId);
        if (job.evaluator != address(this)) revert NotEvaluator();
        if (job.status != IAgenticCommerce.JobStatus.Funded) revert WrongStatus();
        if (block.timestamp < job.fundedAt + SUBMIT_GRACE) revert GraceNotOver();
        escrow.reject(jobId, NO_DELIVERABLE, "");
    }

    /// @notice Records the Sui transaction that gave the client access to the paid exploit.
    /// @dev Only for jobs already paid, so access is never handed over before payment.
    function recordHandover(uint256 jobId, bytes32 suiDigest) external {
        _recordHandover(msg.sender, jobId, suiDigest);
    }

    /// @notice Records a handover signed via EIP-712 by an active signer; anyone may relay it.
    function recordHandoverBySig(SignedHandover calldata handover, bytes calldata signature)
        external
    {
        address signer = ECDSA.recoverCalldata(handoverDigest(handover), signature);
        _recordHandover(signer, handover.jobId, handover.suiDigest);
    }

    /// @notice Proposes replacing `oldSigner` (and/or its payout address) after `rotationDelay`.
    /// @param attestationDigest Sui digest where the enclave published its new address.
    function proposeRotation(
        address oldSigner,
        address newSigner,
        address newPayout,
        bytes32 attestationDigest
    ) external {
        if (msg.sender != admin) revert NotAdmin();
        if (pendingRotation.slot != 0) revert RotationPending();

        uint256 slot = signerSlot[oldSigner];
        if (slot == 0) revert NotSigner();
        if (newSigner == address(0) || newPayout == address(0)) revert ZeroAddress();
        if (attestationDigest == bytes32(0)) revert EmptyAttestation();

        if (newSigner == oldSigner) {
            if (newPayout == slotPayout[slot]) revert InvalidRotation();
        } else if (signerSlot[newSigner] != 0) {
            revert AlreadySigner();
        }

        uint256 executableAt = block.timestamp + rotationDelay;
        pendingRotation = PendingRotation({
            slot: slot,
            oldSigner: oldSigner,
            newSigner: newSigner,
            newPayout: newPayout,
            attestationDigest: attestationDigest,
            executableAt: executableAt
        });

        emit RotationProposed(
            slot, oldSigner, newSigner, newPayout, attestationDigest, executableAt
        );
    }

    /// @notice Cancels the currently pending signer rotation.
    function cancelRotation() external {
        if (msg.sender != admin) revert NotAdmin();
        PendingRotation memory pending = pendingRotation;
        if (pending.slot == 0) revert NoPendingRotation();
        delete pendingRotation;
        emit RotationCancelled(pending.slot, pending.oldSigner, pending.newSigner);
    }

    /// @notice Applies the pending rotation once `rotationDelay` has elapsed; anyone may call it.
    function applyRotation() external {
        PendingRotation memory pending = pendingRotation;
        if (pending.slot == 0) revert NoPendingRotation();
        if (block.timestamp < pending.executableAt) revert RotationNotReady();

        delete pendingRotation;
        if (pending.newSigner != pending.oldSigner) {
            delete signerSlot[pending.oldSigner];
            signerSlot[pending.newSigner] = pending.slot;
            slotSigner[pending.slot] = pending.newSigner;
        }
        slotPayout[pending.slot] = pending.newPayout;

        emit RotationApplied(
            pending.slot,
            pending.oldSigner,
            pending.newSigner,
            pending.newPayout,
            pending.attestationDigest
        );
    }

    function _recordVote(
        address signer,
        uint256 slot,
        uint256 jobId,
        bool pass,
        bytes32 verdictHash
    ) private {
        // checking both slot and signer blocks double voting across a mid-job rotation
        if (slotHasVoted[jobId][slot] || hasVoted[jobId][signer]) revert AlreadyVoted();

        slotHasVoted[jobId][slot] = true;
        hasVoted[jobId][signer] = true;
        bytes32 key = keccak256(abi.encode(pass, verdictHash));
        uint256 count = ++votes[jobId][key];
        _payoutsByKey[jobId][key].push(slotPayout[slot]);
        emit VoteCast(jobId, signer, pass, verdictHash);

        if (count == threshold) {
            settledKey[jobId] = key;
            emit Verdict(jobId, pass, verdictHash);
            if (pass) {
                escrow.complete(jobId, verdictHash, "");
            } else {
                escrow.reject(jobId, verdictHash, "");
            }
        }
    }

    function _recordHandover(address signer, uint256 jobId, bytes32 suiDigest) private {
        if (signerSlot[signer] == 0) revert NotSigner();
        if (suiDigest == bytes32(0)) revert EmptyDigest();
        IAgenticCommerce.Job memory job = escrow.getJob(jobId);
        if (job.evaluator != address(this)) revert NotEvaluator();
        if (job.status != IAgenticCommerce.JobStatus.Completed) revert WrongStatus();
        bytes32 key = keccak256(abi.encode(jobId, signer, suiDigest));
        if (handoverRecorded[key]) revert AlreadyRecorded();
        handoverRecorded[key] = true;
        emit AccessHandedOver(jobId, signer, suiDigest);
    }
}
