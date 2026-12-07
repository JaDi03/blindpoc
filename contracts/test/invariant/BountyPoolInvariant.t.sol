// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {AgenticEscrow} from "../../src/AgenticEscrow.sol";
import {BlindEvaluator} from "../../src/BlindEvaluator.sol";
import {BountyPool} from "../../src/BountyPool.sol";
import {IAgenticCommerce} from "../../src/interfaces/IAgenticCommerce.sol";
import {MockUSDC} from "../mocks/MockUSDC.sol";

/// @notice Drives the pool with random sequences of whitehat, evaluator and owner actions.
contract PoolHandler is Test {
    AgenticEscrow internal immutable escrow;
    BlindEvaluator internal immutable evaluator;
    BountyPool internal immutable pool;
    MockUSDC internal immutable usdc;
    address internal immutable signer;
    address internal immutable owner;
    uint256 internal immutable poolId;

    address[] public actors;
    uint256[] public jobIds;
    mapping(uint256 jobId => bool) public released;

    uint256 public unreleasedBonds;
    uint256 public paidToWhitehats;
    uint256 public ownerBondClaims;

    constructor(
        AgenticEscrow escrow_,
        BlindEvaluator evaluator_,
        BountyPool pool_,
        MockUSDC usdc_,
        address signer_,
        address owner_,
        uint256 poolId_,
        address[] memory actors_
    ) {
        escrow = escrow_;
        evaluator = evaluator_;
        pool = pool_;
        usdc = usdc_;
        signer = signer_;
        owner = owner_;
        poolId = poolId_;
        actors = actors_;
    }

    function jobCount() external view returns (uint256) {
        return jobIds.length;
    }

    function open(uint256 actorSeed, bool submitNow) external {
        address whitehat = actors[actorSeed % actors.length];
        vm.startPrank(whitehat);
        try pool.open(poolId) returns (uint256 jobId) {
            jobIds.push(jobId);
            (,,, uint256 bond,,,,,,) = pool.pools(poolId);
            unreleasedBonds += bond;
            if (submitNow) escrow.submit(jobId, keccak256(abi.encode(jobId)), "");
        } catch {}
        vm.stopPrank();
    }

    function submit(uint256 seed) external {
        if (jobIds.length == 0) return;
        uint256 jobId = jobIds[seed % jobIds.length];
        vm.prank(escrow.getJob(jobId).provider);
        try escrow.submit(jobId, keccak256(abi.encode(jobId)), "") {} catch {}
    }

    function vote(uint256 seed, bool pass) external {
        if (jobIds.length == 0) return;
        uint256 jobId = jobIds[seed % jobIds.length];
        IAgenticCommerce.Job memory job = escrow.getJob(jobId);
        vm.prank(signer);
        try evaluator.vote(jobId, pass, keccak256("verdict")) {
            if (pass) paidToWhitehats += job.budget;
        } catch {}
    }

    function rejectUnsubmitted(uint256 seed) external {
        if (jobIds.length == 0) return;
        try evaluator.rejectUnsubmitted(jobIds[seed % jobIds.length]) {} catch {}
    }

    function release(uint256 seed) external {
        if (jobIds.length == 0) return;
        uint256 jobId = jobIds[seed % jobIds.length];
        (,, uint256 bond,) = pool.entries(jobId);
        try pool.release(jobId) {
            released[jobId] = true;
            unreleasedBonds -= bond;
        } catch {}
    }

    function claim(uint256 actorSeed) external {
        address account = actorSeed % 4 == 3 ? owner : actors[actorSeed % actors.length];
        uint256 amount = pool.claimable(account);
        vm.prank(account);
        try pool.claim() {
            if (account == owner) ownerBondClaims += amount;
        } catch {}
    }

    function withdraw() external {
        vm.prank(owner);
        try pool.withdraw(poolId) {} catch {}
    }

    function warp(uint256 secondsAhead) external {
        vm.warp(block.timestamp + bound(secondsAhead, 0, 2 hours));
    }
}

contract BountyPoolInvariantTest is Test {
    AgenticEscrow internal escrow;
    BlindEvaluator internal evaluator;
    BountyPool internal pool;
    MockUSDC internal usdc;
    PoolHandler internal handler;

    address internal owner = makeAddr("owner");
    address internal signer = makeAddr("signer");
    address[] internal actors;

    uint256 internal constant PAYOUT = 1_000_000;
    uint256 internal constant MAX_WINNERS = 3;
    uint256 internal poolId;

    function setUp() public {
        usdc = new MockUSDC();
        escrow = new AgenticEscrow(IERC20(address(usdc)));
        address[] memory signers = new address[](1);
        signers[0] = signer;
        evaluator = new BlindEvaluator(escrow, signers, 1);
        pool = new BountyPool(escrow, address(evaluator));

        usdc.mint(owner, MAX_WINNERS * PAYOUT);
        vm.startPrank(owner);
        usdc.approve(address(pool), type(uint256).max);
        poolId = pool.createPool(
            keccak256("spec"), "", PAYOUT, MAX_WINNERS, block.timestamp + 1 days, 1 hours, 10_000
        );
        vm.stopPrank();

        for (uint256 i = 0; i < 3; ++i) {
            address actor = makeAddr(string.concat("whitehat", vm.toString(i)));
            actors.push(actor);
            usdc.mint(actor, 1_000_000);
            vm.prank(actor);
            usdc.approve(address(pool), type(uint256).max);
        }

        handler = new PoolHandler(escrow, evaluator, pool, usdc, signer, owner, poolId, actors);
        targetContract(address(handler));
    }

    function _pool()
        internal
        view
        returns (uint256 payout, uint256 funds, uint256 winners, uint256 active)
    {
        uint16 w;
        uint16 a;
        (,, payout,, funds,,,, w, a) = pool.pools(poolId);
        winners = w;
        active = a;
    }

    /// Whitehats are never paid more than the rewards the owner deposited.
    function invariant_neverPaysMoreThanDeposited() public view {
        (uint256 payout,, uint256 winners, uint256 active) = _pool();
        assertLe(handler.paidToWhitehats(), MAX_WINNERS * payout);
        assertLe(winners + active, MAX_WINNERS);
        assertEq(handler.paidToWhitehats(), _completedJobs() * payout);
    }

    /// Every token the pool holds is accounted for: free rewards, refunds not yet released,
    /// bonds in play, bonds owed and burned bonds. Nothing can be taken out by anyone else.
    function invariant_poolBalanceIsFullyAccounted() public view {
        (uint256 payout, uint256 funds,,) = _pool();
        uint256 refundedUnreleased;
        uint256 n = handler.jobCount();
        for (uint256 i = 0; i < n; ++i) {
            uint256 jobId = handler.jobIds(i);
            IAgenticCommerce.JobStatus status = escrow.getJob(jobId).status;
            if (
                !handler.released(jobId)
                    && (status == IAgenticCommerce.JobStatus.Rejected
                        || status == IAgenticCommerce.JobStatus.Expired)
            ) refundedUnreleased += payout;
        }
        uint256 owed = pool.claimable(owner);
        for (uint256 i = 0; i < actors.length; ++i) {
            owed += pool.claimable(actors[i]);
        }
        assertEq(
            usdc.balanceOf(address(pool)),
            funds + refundedUnreleased + handler.unreleasedBonds() + owed + pool.burnedBonds()
        );
    }

    /// The escrow holds exactly the rewards of jobs still waiting for a verdict or expiry.
    function invariant_escrowHoldsOnlyLiveRewards() public view {
        uint256 live;
        uint256 n = handler.jobCount();
        for (uint256 i = 0; i < n; ++i) {
            IAgenticCommerce.Job memory job = escrow.getJob(handler.jobIds(i));
            if (
                job.status == IAgenticCommerce.JobStatus.Funded
                    || job.status == IAgenticCommerce.JobStatus.Submitted
            ) live += job.budget;
        }
        assertEq(usdc.balanceOf(address(escrow)), live);
    }

    /// Rewards are either free in the pool, held by a live or unreleased job, or paid out.
    function invariant_rewardsConserved() public view {
        (uint256 payout, uint256 funds,,) = _pool();
        uint256 inFlight;
        uint256 n = handler.jobCount();
        for (uint256 i = 0; i < n; ++i) {
            uint256 jobId = handler.jobIds(i);
            if (!handler.released(jobId)) {
                IAgenticCommerce.JobStatus status = escrow.getJob(jobId).status;
                if (status != IAgenticCommerce.JobStatus.Completed) inFlight += payout;
            }
        }
        uint256 withdrawn = usdc.balanceOf(owner);
        assertEq(
            funds + inFlight + handler.paidToWhitehats() + withdrawn - handler.ownerBondClaims(),
            MAX_WINNERS * payout
        );
    }

    /// Every job still holding a reward has a reachable end: it expires within the pool's job
    /// duration, after which anyone can return the money with `claimRefund`.
    function invariant_everyLiveJobCanEnd() public view {
        uint256 n = handler.jobCount();
        for (uint256 i = 0; i < n; ++i) {
            IAgenticCommerce.Job memory job = escrow.getJob(handler.jobIds(i));
            if (
                job.status == IAgenticCommerce.JobStatus.Funded
                    || job.status == IAgenticCommerce.JobStatus.Submitted
            ) {
                assertLe(job.expiredAt, job.fundedAt + 1 hours);
            }
        }
    }

    function _completedJobs() internal view returns (uint256 count) {
        uint256 n = handler.jobCount();
        for (uint256 i = 0; i < n; ++i) {
            if (escrow.getJob(handler.jobIds(i)).status == IAgenticCommerce.JobStatus.Completed) {
                ++count;
            }
        }
    }
}
