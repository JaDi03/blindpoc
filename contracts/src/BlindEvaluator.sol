// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IAgenticCommerce} from "./interfaces/IAgenticCommerce.sol";

/// @title BlindEvaluator
/// @notice ERC-8183 evaluator that settles a job once a majority of fixed signers report the
/// same verdict. Each signer runs the same deterministic check of the submitted exploit.
/// @dev Signers and threshold are fixed at deployment; there is no admin. The threshold must be
/// a strict majority, so two different verdicts can never both reach it.
contract BlindEvaluator {
    /// @notice Largest signer set accepted.
    uint256 public constant MAX_SIGNERS = 16;

    /// @notice Time a funded job may wait for its deliverable before anyone can reject it.
    uint256 public constant SUBMIT_GRACE = 10 minutes;

    /// @notice Reason recorded when a job is rejected for having no deliverable.
    bytes32 public constant NO_DELIVERABLE = keccak256("blindpoc.no-deliverable");

    /// @notice Escrow whose jobs this contract evaluates.
    IAgenticCommerce public immutable escrow;

    /// @notice Matching votes needed to settle a job.
    uint256 public immutable threshold;

    /// @notice Number of signers.
    uint256 public immutable signerCount;

    /// @notice Whether an address may vote.
    mapping(address account => bool) public isSigner;

    /// @notice Whether a signer already voted on a job.
    mapping(uint256 jobId => mapping(address signer => bool)) public hasVoted;

    /// @notice Votes per job for each (pass, verdictHash) pair.
    mapping(uint256 jobId => mapping(bytes32 verdictKey => uint256)) public votes;

    event VoteCast(uint256 indexed jobId, address indexed signer, bool pass, bytes32 verdictHash);
    event Verdict(uint256 indexed jobId, bool pass, bytes32 verdictHash);
    event AccessHandedOver(uint256 indexed jobId, address indexed signer, bytes32 suiDigest);

    error ZeroAddress();
    error InvalidSignerSet();
    error InvalidThreshold();
    error NotSigner();
    error NotEvaluator();
    error WrongStatus();
    error AlreadyVoted();
    error EmptyVerdict();
    error GraceNotOver();

    constructor(IAgenticCommerce escrow_, address[] memory signers, uint256 threshold_) {
        if (address(escrow_) == address(0)) revert ZeroAddress();
        uint256 count = signers.length;
        if (count == 0 || count > MAX_SIGNERS) revert InvalidSignerSet();
        if (threshold_ == 0 || threshold_ > count || threshold_ * 2 <= count) {
            revert InvalidThreshold();
        }
        for (uint256 i = 0; i < count; ++i) {
            address signer = signers[i];
            if (signer == address(0) || isSigner[signer]) revert InvalidSignerSet();
            isSigner[signer] = true;
        }
        escrow = escrow_;
        threshold = threshold_;
        signerCount = count;
    }

    /// @notice Records a signer's verdict and settles the job when a majority agrees.
    /// @param pass True when the exploit broke a promise of the bounty's rules.
    /// @param verdictHash Hash of the public verdict file; it becomes the settlement reason.
    function vote(uint256 jobId, bool pass, bytes32 verdictHash) external {
        if (!isSigner[msg.sender]) revert NotSigner();
        if (verdictHash == bytes32(0)) revert EmptyVerdict();
        IAgenticCommerce.Job memory job = escrow.getJob(jobId);
        if (job.evaluator != address(this)) revert NotEvaluator();
        if (job.status != IAgenticCommerce.JobStatus.Submitted) revert WrongStatus();
        if (hasVoted[jobId][msg.sender]) revert AlreadyVoted();

        hasVoted[jobId][msg.sender] = true;
        bytes32 key = keccak256(abi.encode(pass, verdictHash));
        uint256 count = ++votes[jobId][key];
        emit VoteCast(jobId, msg.sender, pass, verdictHash);

        if (count == threshold) {
            emit Verdict(jobId, pass, verdictHash);
            if (pass) {
                escrow.complete(jobId, verdictHash, "");
            } else {
                escrow.reject(jobId, verdictHash, "");
            }
        }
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
        if (!isSigner[msg.sender]) revert NotSigner();
        IAgenticCommerce.Job memory job = escrow.getJob(jobId);
        if (job.evaluator != address(this)) revert NotEvaluator();
        if (job.status != IAgenticCommerce.JobStatus.Completed) revert WrongStatus();
        emit AccessHandedOver(jobId, msg.sender, suiDigest);
    }
}
