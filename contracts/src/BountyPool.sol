// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {AgenticEscrow} from "./AgenticEscrow.sol";
import {BlindEvaluator} from "./BlindEvaluator.sol";
import {IAgenticCommerce} from "./interfaces/IAgenticCommerce.sol";

/// @title BountyPool
/// @notice Open bug bounty: the owner deposits rewards and evaluation fees up front, any whitehat
/// opens a job without the owner's permission, and the evaluator alone decides who is paid.
/// @dev The pool is the client of every job it opens in the escrow. Rewards sit in `funds` or in
/// the escrow; evaluation fees sit in `feeFunds` until reserved by `open` and split equally
/// across the majority voters' payout addresses in `release` (or returned to `feeFunds` if the job
/// ends without evaluation). Both bonds and evaluation fees are paid out with `claim`, so a
/// blocked account cannot stall others. A bond is returned when the whitehat is paid or the job
/// expires after a submission, and is burned otherwise; it never goes to the pool owner.
contract BountyPool is ReentrancyGuard {
    using SafeERC20 for IERC20;

    uint256 public constant MAX_WINNERS = 100;
    uint256 public constant MIN_JOB_DURATION = 30 minutes;
    uint256 public constant MAX_JOB_DURATION = 30 days;
    uint256 public constant MAX_SPEC_URI_BYTES = 256;

    struct Pool {
        address owner;
        bytes32 specHash;
        uint256 payout;
        uint256 bond;
        uint256 evaluationFee;
        uint256 funds;
        uint256 feeFunds;
        uint64 endTime;
        uint32 jobDuration;
        uint16 maxWinners;
        uint16 winners;
        uint16 active;
    }

    struct Entry {
        uint256 poolId;
        address whitehat;
        uint256 bond;
        uint256 fee;
        bool released;
    }

    /// @notice Escrow that holds each job's reward while it is evaluated.
    AgenticEscrow public immutable escrow;

    /// @notice Evaluator of every job; fixed so a pool owner cannot pick one that never pays.
    BlindEvaluator public immutable evaluator;

    /// @notice Token rewards, bonds and evaluation fees are paid in.
    IERC20 public immutable token;

    /// @notice Number of pools created; pool ids start at 1.
    uint256 public poolCount;

    /// @notice Bonds of rejected jobs and of jobs that expired without a deliverable; they stay
    /// locked here for good.
    uint256 public burnedBonds;

    mapping(uint256 poolId => Pool) public pools;
    mapping(uint256 jobId => Entry) public entries;

    /// @notice Bonds and evaluation fees each account can withdraw with `claim`.
    mapping(address account => uint256) public claimable;

    event PoolCreated(
        uint256 indexed poolId,
        address indexed owner,
        bytes32 specHash,
        string specUri,
        uint256 payout,
        uint256 maxWinners,
        uint256 endTime,
        uint256 jobDuration,
        uint256 bond,
        uint256 evaluationFee,
        uint256 feeBudget
    );
    event FeesToppedUp(uint256 indexed poolId, address indexed payer, uint256 amount);
    event EntryOpened(uint256 indexed poolId, uint256 indexed jobId, address indexed whitehat);
    event EntryReleased(
        uint256 indexed poolId, uint256 indexed jobId, IAgenticCommerce.JobStatus status
    );
    event EvaluationFeeDistributed(
        uint256 indexed poolId, uint256 indexed jobId, uint256 totalFee, uint256 recipients
    );
    event EvaluationFeeRefunded(uint256 indexed poolId, uint256 indexed jobId, uint256 amount);
    event BondBurned(uint256 indexed jobId, uint256 amount);
    event Withdrawn(uint256 indexed poolId, address indexed owner, uint256 amount);
    event Claimed(address indexed account, uint256 amount);

    error ZeroAddress();
    error EscrowMismatch();
    error InvalidPool();
    error InvalidParams();
    error Unauthorized();
    error PoolClosed();
    error PoolStillOpen();
    error NoSlotAvailable();
    error NoFeeFunds();
    error UnknownEntry();
    error AlreadyReleased();
    error NotSettled();
    error NothingToClaim();
    error TransferAmountMismatch();

    constructor(AgenticEscrow escrow_, BlindEvaluator evaluator_) {
        if (address(escrow_) == address(0) || address(evaluator_) == address(0)) {
            revert ZeroAddress();
        }
        if (address(evaluator_.escrow()) != address(escrow_)) revert EscrowMismatch();
        escrow = escrow_;
        evaluator = evaluator_;
        token = escrow_.paymentToken();
    }

    /// @notice Creates a pool and deposits `payout * maxWinners + feeBudget` from the caller.
    /// @dev When `evaluationFee > 0`, requires `bond >= evaluationFee` so spam submissions cost
    /// an attacker at least the evaluation fee, and requires `feeBudget >= evaluationFee * maxWinners`.
    /// @param specHash Hash of the public rules file (target, setup, promises) published first.
    /// @param specUri Where that rules file can be read.
    function createPool(
        bytes32 specHash,
        string calldata specUri,
        uint256 payout,
        uint256 maxWinners,
        uint256 endTime,
        uint256 jobDuration,
        uint256 bond,
        uint256 evaluationFee,
        uint256 feeBudget
    ) external nonReentrant returns (uint256 poolId) {
        if (
            specHash == bytes32(0) || payout == 0 || maxWinners == 0 || maxWinners > MAX_WINNERS
                || endTime <= block.timestamp || endTime > type(uint64).max
                || jobDuration < MIN_JOB_DURATION || jobDuration > MAX_JOB_DURATION
                || bytes(specUri).length > MAX_SPEC_URI_BYTES || msg.sender == address(evaluator)
        ) revert InvalidParams();

        if (evaluationFee == 0) {
            if (feeBudget != 0) revert InvalidParams();
        } else {
            if (bond < evaluationFee || feeBudget < evaluationFee * maxWinners) {
                revert InvalidParams();
            }
        }

        uint256 rewards = payout * maxWinners;
        poolId = ++poolCount;
        pools[poolId] = Pool({
            owner: msg.sender,
            specHash: specHash,
            payout: payout,
            bond: bond,
            evaluationFee: evaluationFee,
            funds: rewards,
            feeFunds: feeBudget,
            endTime: uint64(endTime),
            jobDuration: uint32(jobDuration),
            maxWinners: uint16(maxWinners),
            winners: 0,
            active: 0
        });
        _pull(msg.sender, rewards + feeBudget);

        emit PoolCreated(
            poolId,
            msg.sender,
            specHash,
            specUri,
            payout,
            maxWinners,
            endTime,
            jobDuration,
            bond,
            evaluationFee,
            feeBudget
        );
    }

    /// @notice Adds funds to a pool's evaluation fee budget while the pool is open.
    function topUpFees(uint256 poolId, uint256 amount) external nonReentrant {
        Pool storage pool = _pool(poolId);
        if (block.timestamp >= pool.endTime) revert PoolClosed();
        if (amount == 0 || pool.evaluationFee == 0) revert InvalidParams();

        _pull(msg.sender, amount);
        pool.feeFunds += amount;
        emit FeesToppedUp(poolId, msg.sender, amount);
    }

    /// @notice Opens a funded job for the caller, who must then call `escrow.submit` as the
    /// provider. On Arc, Multicall3From batches both calls in one transaction and keeps the caller
    /// as `msg.sender`; a plain Multicall3 would not, because the batch contract becomes the caller.
    function open(uint256 poolId) external nonReentrant returns (uint256 jobId) {
        Pool storage pool = _pool(poolId);
        if (block.timestamp >= pool.endTime) revert PoolClosed();
        if (msg.sender == pool.owner || msg.sender == address(evaluator)) revert Unauthorized();
        if (uint256(pool.winners) + pool.active >= pool.maxWinners || pool.funds < pool.payout) {
            revert NoSlotAvailable();
        }
        uint256 fee = pool.evaluationFee;
        if (pool.feeFunds < fee) revert NoFeeFunds();

        uint256 payout = pool.payout;
        uint256 bond = pool.bond;
        pool.funds -= payout;
        pool.feeFunds -= fee;
        pool.active += 1;
        if (bond > 0) _pull(msg.sender, bond);

        jobId = escrow.createJob(
            msg.sender,
            address(evaluator),
            block.timestamp + pool.jobDuration,
            _description(poolId, pool.specHash),
            address(0)
        );
        entries[jobId] =
            Entry({poolId: poolId, whitehat: msg.sender, bond: bond, fee: fee, released: false});

        escrow.setBudget(jobId, payout, "");
        token.forceApprove(address(escrow), payout);
        escrow.fund(jobId, payout, "");

        emit EntryOpened(poolId, jobId, msg.sender);
    }

    /// @notice Settles the pool's books for a finished job; anyone may call it.
    /// @dev Claims the escrow refund first when the job has expired. Distributes any reserved
    /// evaluation fee across the majority voters' payout addresses, or refunds it to `feeFunds`
    /// when the job ended without an evaluator majority.
    function release(uint256 jobId) external nonReentrant {
        Entry storage entry = entries[jobId];
        if (entry.whitehat == address(0)) revert UnknownEntry();
        if (entry.released) revert AlreadyReleased();

        IAgenticCommerce.Job memory job = escrow.getJob(jobId);
        if (
            (job.status == IAgenticCommerce.JobStatus.Funded
                    || job.status == IAgenticCommerce.JobStatus.Submitted)
                && block.timestamp >= job.expiredAt
        ) {
            escrow.claimRefund(jobId);
            job.status = IAgenticCommerce.JobStatus.Expired;
        }

        Pool storage pool = pools[entry.poolId];
        entry.released = true;
        pool.active -= 1;

        // a bond comes back only to a paid whitehat or one the evaluator failed to answer;
        // otherwise it is burned, so filling slots with fake entries always costs a bond
        address bondTo;
        if (job.status == IAgenticCommerce.JobStatus.Completed) {
            pool.winners += 1;
            bondTo = entry.whitehat;
        } else if (job.status == IAgenticCommerce.JobStatus.Rejected) {
            pool.funds += pool.payout;
        } else if (job.status == IAgenticCommerce.JobStatus.Expired) {
            pool.funds += pool.payout;
            if (job.deliverable != bytes32(0)) bondTo = entry.whitehat;
        } else {
            revert NotSettled();
        }

        uint256 bond = entry.bond;
        if (bond > 0) {
            if (bondTo == address(0)) {
                burnedBonds += bond;
                emit BondBurned(jobId, bond);
            } else {
                claimable[bondTo] += bond;
            }
        }

        uint256 fee = entry.fee;
        if (fee > 0) {
            address[] memory recipients = evaluator.majorityPayouts(jobId);
            uint256 count = recipients.length;
            if (
                count > 0
                    && (job.status == IAgenticCommerce.JobStatus.Completed
                        || job.status == IAgenticCommerce.JobStatus.Rejected)
            ) {
                uint256 share = fee / count;
                uint256 remainder = fee % count;
                for (uint256 i = 0; i < count; ++i) {
                    uint256 amount = i == 0 ? share + remainder : share;
                    if (amount > 0) claimable[recipients[i]] += amount;
                }
                emit EvaluationFeeDistributed(entry.poolId, jobId, fee, count);
            } else {
                pool.feeFunds += fee;
                emit EvaluationFeeRefunded(entry.poolId, jobId, fee);
            }
        }

        emit EntryReleased(entry.poolId, jobId, job.status);
    }

    /// @notice Returns to the owner the unreserved rewards and fee funds once the pool has ended.
    function withdraw(uint256 poolId) external nonReentrant {
        Pool storage pool = _pool(poolId);
        if (msg.sender != pool.owner) revert Unauthorized();
        if (block.timestamp < pool.endTime) revert PoolStillOpen();
        uint256 amount = pool.funds + pool.feeFunds;
        pool.funds = 0;
        pool.feeFunds = 0;
        if (amount > 0) token.safeTransfer(msg.sender, amount);
        emit Withdrawn(poolId, msg.sender, amount);
    }

    /// @notice Pays out the caller's accrued bonds and evaluation fees.
    function claim() external nonReentrant {
        uint256 amount = claimable[msg.sender];
        if (amount == 0) revert NothingToClaim();
        claimable[msg.sender] = 0;
        token.safeTransfer(msg.sender, amount);
        emit Claimed(msg.sender, amount);
    }

    function _pull(address from, uint256 amount) private {
        uint256 balanceBefore = token.balanceOf(address(this));
        token.safeTransferFrom(from, address(this), amount);
        // forge-lint: disable-next-line(incorrect-strict-equality)
        if (token.balanceOf(address(this)) - balanceBefore != amount) {
            revert TransferAmountMismatch();
        }
    }

    function _pool(uint256 poolId) private view returns (Pool storage pool) {
        pool = pools[poolId];
        if (pool.owner == address(0)) revert InvalidPool();
    }

    function _description(uint256 poolId, bytes32 specHash) private pure returns (string memory) {
        return string.concat(
            "blindpoc pool ",
            Strings.toString(poolId),
            " spec ",
            Strings.toHexString(uint256(specHash), 32)
        );
    }
}
