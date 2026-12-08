// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {AgenticEscrow} from "../../src/AgenticEscrow.sol";
import {BlindEvaluator} from "../../src/BlindEvaluator.sol";
import {BountyPool} from "../../src/BountyPool.sol";
import {IAgenticCommerce} from "../../src/interfaces/IAgenticCommerce.sol";
import {MockUSDC} from "../mocks/MockUSDC.sol";

/// @notice Drives the pool with random sequences of whitehat, evaluator, admin and owner actions.
contract PoolHandler is Test {
    AgenticEscrow internal immutable escrow;
    BlindEvaluator internal immutable evaluator;
    BountyPool internal immutable pool;
    MockUSDC internal immutable usdc;
    address internal immutable admin;
    address internal immutable owner;
    address internal immutable topUpFunder;
    uint256 internal immutable poolId;

    address[] public actors;
    address[] public allPayouts;
    uint256[] public signerKeys;
    address[] public signerAddrs;
    address[] public rotatedPayouts;

    uint256[] public jobIds;
    mapping(uint256 jobId => bool) public released;

    uint256 public unreleasedBonds;
    uint256 public unreleasedFees;
    uint256 public feesDistributed;
    uint256 public toppedUpFees;
    uint256 public paidToWhitehats;
    uint256 public rewardsWithdrawn;
    uint256 public feesWithdrawn;
    uint256 public ownerBondClaims;

    constructor(
        AgenticEscrow escrow_,
        BlindEvaluator evaluator_,
        BountyPool pool_,
        MockUSDC usdc_,
        address admin_,
        address owner_,
        address topUpFunder_,
        uint256 poolId_,
        address[] memory actors_,
        address[] memory payouts_,
        uint256[] memory signerKeys_
    ) {
        escrow = escrow_;
        evaluator = evaluator_;
        pool = pool_;
        usdc = usdc_;
        admin = admin_;
        owner = owner_;
        topUpFunder = topUpFunder_;
        poolId = poolId_;
        actors = actors_;
        allPayouts = payouts_;
        rotatedPayouts = payouts_;
        signerKeys = signerKeys_;
        for (uint256 i = 0; i < signerKeys_.length; ++i) {
            signerAddrs.push(vm.addr(signerKeys_[i]));
        }
    }

    function jobCount() external view returns (uint256) {
        return jobIds.length;
    }

    function payoutCount() external view returns (uint256) {
        return allPayouts.length;
    }

    function open(uint256 actorSeed, bool submitNow) external {
        address whitehat = actors[actorSeed % actors.length];
        vm.startPrank(whitehat);
        try pool.open(poolId) returns (uint256 jobId) {
            jobIds.push(jobId);
            (,,, uint256 bond, uint256 fee,,,,,,,) = pool.pools(poolId);
            unreleasedBonds += bond;
            unreleasedFees += fee;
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

    function vote(uint256 jobSeed, uint256 slotSeed, bool pass) external {
        if (jobIds.length == 0) return;
        uint256 jobId = jobIds[jobSeed % jobIds.length];
        uint256 slot = (slotSeed % evaluator.signerCount()) + 1;
        address signer = evaluator.slotSigner(slot);
        IAgenticCommerce.Job memory beforeJob = escrow.getJob(jobId);

        vm.prank(signer);
        try evaluator.vote(jobId, pass, keccak256("verdict")) {
            if (
                beforeJob.status != IAgenticCommerce.JobStatus.Completed
                    && escrow.getJob(jobId).status == IAgenticCommerce.JobStatus.Completed
            ) {
                paidToWhitehats += beforeJob.budget;
            }
        } catch {}
    }

    function voteBySig(uint256 jobSeed, uint256 keySeed, bool pass) external {
        if (jobIds.length == 0) return;
        uint256 jobId = jobIds[jobSeed % jobIds.length];
        uint256 key = signerKeys[keySeed % signerKeys.length];
        IAgenticCommerce.Job memory job = escrow.getJob(jobId);
        BlindEvaluator.SignedVerdict memory v = BlindEvaluator.SignedVerdict({
            jobId: jobId,
            deliverable: job.deliverable,
            descriptionHash: keccak256(bytes(job.description)),
            pass: pass,
            verdictHash: keccak256("verdict")
        });
        (uint8 vByte, bytes32 r, bytes32 s) = vm.sign(key, evaluator.verdictDigest(v));
        bytes memory sig = abi.encodePacked(r, s, vByte);

        try evaluator.voteBySig(v, sig) {
            if (
                job.status != IAgenticCommerce.JobStatus.Completed
                    && escrow.getJob(jobId).status == IAgenticCommerce.JobStatus.Completed
            ) {
                paidToWhitehats += job.budget;
            }
        } catch {}
    }

    function rejectUnsubmitted(uint256 seed) external {
        if (jobIds.length == 0) return;
        try evaluator.rejectUnsubmitted(jobIds[seed % jobIds.length]) {} catch {}
    }

    function release(uint256 seed) external {
        if (jobIds.length == 0) return;
        uint256 jobId = jobIds[seed % jobIds.length];
        (,, uint256 bond, uint256 fee,) = pool.entries(jobId);
        try pool.release(jobId) {
            released[jobId] = true;
            unreleasedBonds -= bond;
            unreleasedFees -= fee;
            IAgenticCommerce.JobStatus status = escrow.getJob(jobId).status;
            if (
                fee > 0 && evaluator.majorityPayouts(jobId).length > 0
                    && (status == IAgenticCommerce.JobStatus.Completed
                        || status == IAgenticCommerce.JobStatus.Rejected)
            ) {
                feesDistributed += fee;
            }
        } catch {}
    }

    function claim(uint256 accountSeed) external {
        uint256 total = 1 + actors.length + allPayouts.length;
        uint256 pick = accountSeed % total;
        address account;
        if (pick == 0) account = owner;
        else if (pick <= actors.length) account = actors[pick - 1];
        else account = allPayouts[pick - 1 - actors.length];

        uint256 amount = pool.claimable(account);
        vm.prank(account);
        try pool.claim() {
            if (account == owner) ownerBondClaims += amount;
        } catch {}
    }

    function topUpFees(uint256 rawAmount) external {
        uint256 amount = bound(rawAmount, 1, 50_000);
        vm.prank(topUpFunder);
        try pool.topUpFees(poolId, amount) {
            toppedUpFees += amount;
        } catch {}
    }

    function withdraw() external {
        (,,,,, uint256 freeRewards, uint256 freeFees,,,,,) = pool.pools(poolId);
        vm.prank(owner);
        try pool.withdraw(poolId) {
            rewardsWithdrawn += freeRewards;
            feesWithdrawn += freeFees;
        } catch {}
    }

    function proposeRotation(uint256 slotSeed, uint256 keySeed, uint256 payoutSeed) external {
        uint256 slot = (slotSeed % evaluator.signerCount()) + 1;
        address oldSigner = evaluator.slotSigner(slot);
        address newSigner = signerAddrs[keySeed % signerAddrs.length];
        address newPayout = rotatedPayouts[payoutSeed % rotatedPayouts.length];
        vm.prank(admin);
        try evaluator.proposeRotation(
            oldSigner, newSigner, newPayout, keccak256("sui-attestation")
        ) {}
            catch {}
    }

    function cancelRotation() external {
        vm.prank(admin);
        try evaluator.cancelRotation() {} catch {}
    }

    function applyRotation() external {
        try evaluator.applyRotation() {} catch {}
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
    address internal admin = makeAddr("admin");
    address internal topUpFunder = makeAddr("topUpFunder");
    address[] internal actors;
    address[] internal payouts;
    uint256[] internal signerKeys;

    uint256 internal constant PAYOUT = 1_000_000;
    uint256 internal constant BOND = 20_000;
    uint256 internal constant EVAL_FEE = 10_001;
    uint256 internal constant MAX_WINNERS = 3;
    uint256 internal constant INITIAL_FEE_BUDGET = MAX_WINNERS * EVAL_FEE;
    uint256 internal poolId;

    function setUp() public {
        vm.warp(1_800_000_000);
        usdc = new MockUSDC();
        escrow = new AgenticEscrow(IERC20(address(usdc)));

        address[] memory initSigners = new address[](3);
        address[] memory initPayouts = new address[](3);
        for (uint256 i = 0; i < 6; ++i) {
            uint256 k = uint256(keccak256(abi.encode("invariant-signer", i)));
            signerKeys.push(k);
            address p = makeAddr(string.concat("payout", vm.toString(i)));
            payouts.push(p);
            if (i < 3) {
                initSigners[i] = vm.addr(k);
                initPayouts[i] = p;
            }
        }
        evaluator = new BlindEvaluator(escrow, initSigners, initPayouts, 2, admin, 10 minutes);
        pool = new BountyPool(escrow, evaluator);

        usdc.mint(owner, MAX_WINNERS * PAYOUT + INITIAL_FEE_BUDGET);
        vm.startPrank(owner);
        usdc.approve(address(pool), type(uint256).max);
        poolId = pool.createPool(
            keccak256("spec"),
            "",
            PAYOUT,
            MAX_WINNERS,
            block.timestamp + 1 days,
            1 hours,
            BOND,
            EVAL_FEE,
            INITIAL_FEE_BUDGET
        );
        vm.stopPrank();

        usdc.mint(topUpFunder, 10_000_000);
        vm.prank(topUpFunder);
        usdc.approve(address(pool), type(uint256).max);

        for (uint256 i = 0; i < 3; ++i) {
            address actor = makeAddr(string.concat("whitehat", vm.toString(i)));
            actors.push(actor);
            usdc.mint(actor, 1_000_000);
            vm.prank(actor);
            usdc.approve(address(pool), type(uint256).max);
        }

        handler = new PoolHandler(
            escrow,
            evaluator,
            pool,
            usdc,
            admin,
            owner,
            topUpFunder,
            poolId,
            actors,
            payouts,
            signerKeys
        );
        targetContract(address(handler));
    }

    function _pool()
        internal
        view
        returns (uint256 payout, uint256 funds, uint256 feeFunds, uint256 winners, uint256 active)
    {
        uint16 w;
        uint16 a;
        (,, payout,,, funds, feeFunds,,,, w, a) = pool.pools(poolId);
        winners = w;
        active = a;
    }

    /// Whitehats are never paid more than the rewards the owner deposited.
    function invariant_neverPaysMoreThanDeposited() public view {
        (uint256 payout,,, uint256 winners, uint256 active) = _pool();
        assertLe(handler.paidToWhitehats(), MAX_WINNERS * payout);
        assertLe(winners + active, MAX_WINNERS);
        assertEq(handler.paidToWhitehats(), _completedJobs() * payout);
    }

    /// Every token the pool holds is accounted for: free rewards, free fee funds, refunds not yet
    /// released, bonds in play, fees in play, claimable balances and burned bonds.
    function invariant_poolBalanceIsFullyAccounted() public view {
        (uint256 payout, uint256 funds, uint256 feeFunds,,) = _pool();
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
        for (uint256 i = 0; i < payouts.length; ++i) {
            owed += pool.claimable(payouts[i]);
        }
        assertEq(
            usdc.balanceOf(address(pool)),
            funds + feeFunds + refundedUnreleased + handler.unreleasedBonds()
                + handler.unreleasedFees() + owed + pool.burnedBonds()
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

    /// Rewards are either free in the pool, held by a live or unreleased job, paid out, or
    /// withdrawn by the owner after endTime.
    function invariant_rewardsConserved() public view {
        (uint256 payout, uint256 funds,,,) = _pool();
        uint256 inFlight;
        uint256 n = handler.jobCount();
        for (uint256 i = 0; i < n; ++i) {
            uint256 jobId = handler.jobIds(i);
            if (!handler.released(jobId)) {
                IAgenticCommerce.JobStatus status = escrow.getJob(jobId).status;
                if (status != IAgenticCommerce.JobStatus.Completed) inFlight += payout;
            }
        }
        assertEq(
            funds + inFlight + handler.paidToWhitehats() + handler.rewardsWithdrawn(),
            MAX_WINNERS * payout
        );
    }

    /// Evaluation fees are conserved across free fee funds, live jobs, distributed fees and owner
    /// withdrawals after endTime.
    function invariant_feesConserved() public view {
        (,, uint256 feeFunds,,) = _pool();
        assertEq(
            feeFunds + handler.unreleasedFees() + handler.feesDistributed()
                + handler.feesWithdrawn(),
            INITIAL_FEE_BUDGET + handler.toppedUpFees()
        );
        assertEq(usdc.balanceOf(owner), handler.rewardsWithdrawn() + handler.feesWithdrawn());
    }

    /// Every job still holding a reward expires within the pool's job duration.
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

    /// Signer rotations never alter committee size, strict majority threshold, or allow more than
    /// `threshold` winning voters on any job.
    function invariant_rotationPreservesCommitteeAndMajority() public view {
        assertEq(evaluator.signerCount(), 3);
        assertEq(evaluator.threshold(), 2);
        assertGt(evaluator.threshold() * 2, evaluator.signerCount());
        uint256 n = handler.jobCount();
        for (uint256 i = 0; i < n; ++i) {
            uint256 len = evaluator.majorityPayouts(handler.jobIds(i)).length;
            assertTrue(len == 0 || len == 2);
        }
    }

    /// The pool owner never accrues claimable bonds or evaluation fees.
    function invariant_ownerNeverClaimable() public view {
        assertEq(pool.claimable(owner), 0);
        assertEq(handler.ownerBondClaims(), 0);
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
