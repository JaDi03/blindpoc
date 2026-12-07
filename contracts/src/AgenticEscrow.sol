// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IAgenticCommerce} from "./interfaces/IAgenticCommerce.sol";

/// @title AgenticEscrow
/// @notice ERC-8183 job escrow without hooks, fees, owner or upgrades.
/// @dev The payment token is fixed at deployment. Funds leave the contract only to the job's
/// provider on `complete` or to the job's client on `reject` and `claimRefund`.
contract AgenticEscrow is IAgenticCommerce, ReentrancyGuard {
    using SafeERC20 for IERC20;

    /// @notice Longest description accepted, in bytes.
    uint256 public constant MAX_DESCRIPTION_BYTES = 256;

    /// @notice Token every job is paid in.
    IERC20 public immutable paymentToken;

    /// @notice Number of jobs created; job ids start at 1.
    uint256 public jobCount;

    mapping(uint256 jobId => Job) private _jobs;

    error ZeroAddress();
    error InvalidJob();
    error WrongStatus();
    error Unauthorized();
    error ExpiryInPast();
    error JobExpiredAlready();
    error JobNotExpired();
    error HooksNotSupported();
    error DescriptionTooLong();
    error ProviderAlreadySet();
    error ProviderNotSet();
    error ZeroBudget();
    error BudgetMismatch(uint256 expected, uint256 actual);
    error EmptyDeliverable();
    error TransferAmountMismatch();

    constructor(IERC20 token) {
        if (address(token) == address(0)) revert ZeroAddress();
        paymentToken = token;
    }

    /// @inheritdoc IAgenticCommerce
    function createJob(
        address provider,
        address evaluator,
        uint256 expiredAt,
        string calldata description,
        address hook
    ) external nonReentrant returns (uint256 jobId) {
        if (evaluator == address(0)) revert ZeroAddress();
        if (expiredAt <= block.timestamp) revert ExpiryInPast();
        if (hook != address(0)) revert HooksNotSupported();
        if (bytes(description).length > MAX_DESCRIPTION_BYTES) revert DescriptionTooLong();

        jobId = ++jobCount;
        Job storage job = _jobs[jobId];
        job.id = jobId;
        job.client = msg.sender;
        job.provider = provider;
        job.evaluator = evaluator;
        job.description = description;
        job.expiredAt = expiredAt;

        emit JobCreated(jobId, msg.sender, provider, evaluator, expiredAt, address(0));
        if (provider != address(0)) emit ProviderSet(jobId, provider);
    }

    /// @inheritdoc IAgenticCommerce
    function setProvider(uint256 jobId, address provider, bytes calldata) external nonReentrant {
        Job storage job = _openJob(jobId);
        if (msg.sender != job.client) revert Unauthorized();
        if (job.provider != address(0)) revert ProviderAlreadySet();
        if (provider == address(0)) revert ZeroAddress();

        job.provider = provider;
        emit ProviderSet(jobId, provider);
    }

    /// @inheritdoc IAgenticCommerce
    function setBudget(uint256 jobId, uint256 amount, bytes calldata) external nonReentrant {
        Job storage job = _openJob(jobId);
        if (msg.sender != job.client && msg.sender != job.provider) revert Unauthorized();

        job.budget = amount;
        emit BudgetSet(jobId, amount);
    }

    /// @inheritdoc IAgenticCommerce
    /// @dev Reverts unless the stored budget equals `expectedBudget`, so a budget change sent
    /// just before this call cannot make the client pay a different amount.
    function fund(uint256 jobId, uint256 expectedBudget, bytes calldata) external nonReentrant {
        Job storage job = _openJob(jobId);
        if (msg.sender != job.client) revert Unauthorized();
        if (job.provider == address(0)) revert ProviderNotSet();
        if (job.budget == 0) revert ZeroBudget();
        if (job.budget != expectedBudget) revert BudgetMismatch(expectedBudget, job.budget);
        if (block.timestamp >= job.expiredAt) revert JobExpiredAlready();

        uint256 amount = job.budget;
        job.status = JobStatus.Funded;
        job.fundedAt = block.timestamp;

        uint256 balanceBefore = paymentToken.balanceOf(address(this));
        paymentToken.safeTransferFrom(msg.sender, address(this), amount);
        // forge-lint: disable-next-line(incorrect-strict-equality)
        if (paymentToken.balanceOf(address(this)) - balanceBefore != amount) {
            revert TransferAmountMismatch();
        }

        emit JobFunded(jobId, msg.sender, amount);
    }

    /// @inheritdoc IAgenticCommerce
    /// @dev Only a funded, unexpired job accepts a deliverable.
    function submit(uint256 jobId, bytes32 deliverable, bytes calldata) external nonReentrant {
        Job storage job = _existingJob(jobId);
        if (job.status != JobStatus.Funded) revert WrongStatus();
        if (msg.sender != job.provider) revert Unauthorized();
        if (block.timestamp >= job.expiredAt) revert JobExpiredAlready();
        if (deliverable == bytes32(0)) revert EmptyDeliverable();

        job.status = JobStatus.Submitted;
        job.deliverable = deliverable;
        emit JobSubmitted(jobId, msg.sender, deliverable);
    }

    /// @inheritdoc IAgenticCommerce
    function complete(uint256 jobId, bytes32 reason, bytes calldata) external nonReentrant {
        Job storage job = _existingJob(jobId);
        if (job.status != JobStatus.Submitted) revert WrongStatus();
        if (msg.sender != job.evaluator) revert Unauthorized();

        job.status = JobStatus.Completed;
        uint256 amount = job.budget;
        address provider = job.provider;

        emit JobCompleted(jobId, msg.sender, reason);
        paymentToken.safeTransfer(provider, amount);
        emit PaymentReleased(jobId, provider, amount);
    }

    /// @inheritdoc IAgenticCommerce
    function reject(uint256 jobId, bytes32 reason, bytes calldata) external nonReentrant {
        Job storage job = _existingJob(jobId);
        JobStatus previous = job.status;

        if (previous == JobStatus.Open) {
            if (msg.sender != job.client) revert Unauthorized();
        } else if (previous == JobStatus.Funded || previous == JobStatus.Submitted) {
            if (msg.sender != job.evaluator) revert Unauthorized();
        } else {
            revert WrongStatus();
        }

        job.status = JobStatus.Rejected;
        emit JobRejected(jobId, msg.sender, reason);

        if (previous != JobStatus.Open) _refund(jobId, job);
    }

    /// @inheritdoc IAgenticCommerce
    /// @dev Anyone may call it once the job has expired; the escrow always returns to the client.
    function claimRefund(uint256 jobId) external nonReentrant {
        Job storage job = _existingJob(jobId);
        if (job.status != JobStatus.Funded && job.status != JobStatus.Submitted) {
            revert WrongStatus();
        }
        if (block.timestamp < job.expiredAt) revert JobNotExpired();

        job.status = JobStatus.Expired;
        emit JobExpired(jobId);
        _refund(jobId, job);
    }

    /// @inheritdoc IAgenticCommerce
    function getJob(uint256 jobId) external view returns (Job memory) {
        return _existingJob(jobId);
    }

    function _refund(uint256 jobId, Job storage job) private {
        uint256 amount = job.budget;
        address client = job.client;
        paymentToken.safeTransfer(client, amount);
        emit Refunded(jobId, client, amount);
    }

    function _existingJob(uint256 jobId) private view returns (Job storage job) {
        job = _jobs[jobId];
        if (job.id == 0) revert InvalidJob();
    }

    function _openJob(uint256 jobId) private view returns (Job storage job) {
        job = _existingJob(jobId);
        if (job.status != JobStatus.Open) revert WrongStatus();
    }
}
