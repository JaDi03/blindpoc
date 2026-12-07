// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {AgenticEscrow} from "../src/AgenticEscrow.sol";
import {BlindEvaluator} from "../src/BlindEvaluator.sol";
import {BountyPool} from "../src/BountyPool.sol";
import {IAgenticCommerce} from "../src/interfaces/IAgenticCommerce.sol";
import {MockUSDC} from "./mocks/MockUSDC.sol";
import {BlockingToken} from "./mocks/BlockingToken.sol";
import {FeeOnTransferToken} from "./mocks/FeeOnTransferToken.sol";

contract BountyPoolTest is Test {
    AgenticEscrow internal escrow;
    BlindEvaluator internal evaluator;
    BountyPool internal pool;
    MockUSDC internal usdc;

    address internal owner = makeAddr("owner");
    address internal signer = makeAddr("signer");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal stranger = makeAddr("stranger");

    uint256 internal constant PAYOUT = 1_000_000;
    uint256 internal constant BOND = 10_000;
    uint256 internal constant DURATION = 1 hours;
    bytes32 internal constant SPEC = keccak256("spec");
    bytes32 internal constant POC = keccak256("poc");
    bytes32 internal constant VERDICT = keccak256("verdict");

    uint256 internal poolId;
    uint256 internal endTime;

    function setUp() public {
        vm.warp(1_800_000_000);
        usdc = new MockUSDC();
        escrow = new AgenticEscrow(IERC20(address(usdc)));
        address[] memory signers = new address[](1);
        signers[0] = signer;
        evaluator = new BlindEvaluator(escrow, signers, 1);
        pool = new BountyPool(escrow, address(evaluator));

        address[3] memory funded = [owner, alice, bob];
        for (uint256 i = 0; i < funded.length; ++i) {
            usdc.mint(funded[i], 100 * PAYOUT);
            vm.prank(funded[i]);
            usdc.approve(address(pool), type(uint256).max);
        }
        endTime = block.timestamp + 7 days;
        poolId = _createPool(2);
    }

    function _createPool(uint256 maxWinners) internal returns (uint256 id) {
        vm.prank(owner);
        id = pool.createPool(SPEC, "morse://spec", PAYOUT, maxWinners, endTime, DURATION, BOND);
    }

    function _openAndSubmit(address whitehat) internal returns (uint256 jobId) {
        vm.startPrank(whitehat);
        jobId = pool.open(poolId);
        escrow.submit(jobId, POC, "");
        vm.stopPrank();
    }

    function _verdict(uint256 jobId, bool pass) internal {
        vm.prank(signer);
        evaluator.vote(jobId, pass, VERDICT);
    }

    function _funds(uint256 id) internal view returns (uint256 funds) {
        (,,,, funds,,,,,) = pool.pools(id);
    }

    function _counts(uint256 id) internal view returns (uint16 winners, uint16 active) {
        (,,,,,,,, winners, active) = pool.pools(id);
    }

    // --- creation ---

    function test_createPool_depositsAllRewards() public view {
        assertEq(usdc.balanceOf(address(pool)), 2 * PAYOUT);
        assertEq(_funds(poolId), 2 * PAYOUT);
    }

    function test_createPool_rejectsBadParams() public {
        vm.startPrank(owner);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(bytes32(0), "", PAYOUT, 1, endTime, DURATION, BOND);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", 0, 1, endTime, DURATION, BOND);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 0, endTime, DURATION, BOND);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 101, endTime, DURATION, BOND);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 1, block.timestamp, DURATION, BOND);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 1, endTime, 29 minutes, BOND);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 1, endTime, 31 days, BOND);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, string(new bytes(257)), PAYOUT, 1, endTime, DURATION, BOND);
        vm.stopPrank();
    }

    // --- open ---

    function test_open_anyoneGetsAFundedJob() public {
        uint256 before = usdc.balanceOf(alice);
        vm.prank(alice);
        uint256 jobId = pool.open(poolId);

        IAgenticCommerce.Job memory job = escrow.getJob(jobId);
        assertEq(job.client, address(pool));
        assertEq(job.provider, alice);
        assertEq(job.evaluator, address(evaluator));
        assertEq(job.budget, PAYOUT);
        assertEq(job.expiredAt, block.timestamp + DURATION);
        assertEq(uint8(job.status), uint8(IAgenticCommerce.JobStatus.Funded));
        assertEq(usdc.balanceOf(alice), before - BOND);
        assertEq(_funds(poolId), PAYOUT);
    }

    function test_open_refusals() public {
        vm.prank(owner);
        vm.expectRevert(BountyPool.Unauthorized.selector);
        pool.open(poolId);

        vm.expectRevert(BountyPool.InvalidPool.selector);
        pool.open(99);

        vm.prank(alice);
        pool.open(poolId);
        vm.prank(bob);
        pool.open(poolId);
        vm.prank(stranger);
        vm.expectRevert(BountyPool.NoSlotAvailable.selector);
        pool.open(poolId);

        vm.warp(endTime);
        vm.prank(alice);
        vm.expectRevert(BountyPool.PoolClosed.selector);
        pool.open(poolId);
    }

    // --- outcomes ---

    function test_pass_paysWhitehatAndReturnsBond() public {
        uint256 jobId = _openAndSubmit(alice);
        uint256 before = usdc.balanceOf(alice);
        _verdict(jobId, true);
        assertEq(usdc.balanceOf(alice), before + PAYOUT);

        pool.release(jobId);
        (uint16 winners, uint16 active) = _counts(poolId);
        assertEq(winners, 1);
        assertEq(active, 0);
        assertEq(pool.claimable(alice), BOND);

        vm.prank(alice);
        pool.claim();
        assertEq(usdc.balanceOf(alice), before + PAYOUT + BOND);
    }

    function test_fail_returnsRewardToPoolAndBurnsBond() public {
        uint256 jobId = _openAndSubmit(alice);
        _verdict(jobId, false);
        pool.release(jobId);
        assertEq(_funds(poolId), 2 * PAYOUT);
        assertEq(pool.burnedBonds(), BOND);
        assertEq(pool.claimable(owner), 0, "the owner never earns from a rejection");
        assertEq(pool.claimable(alice), 0);
    }

    function test_unsubmitted_burnsBondAndFreesSlot() public {
        vm.prank(alice);
        uint256 jobId = pool.open(poolId);
        vm.prank(bob);
        pool.open(poolId);

        vm.warp(block.timestamp + evaluator.SUBMIT_GRACE());
        evaluator.rejectUnsubmitted(jobId);
        pool.release(jobId);

        assertEq(pool.burnedBonds(), BOND);
        assertEq(pool.claimable(owner), 0);
        assertEq(_funds(poolId), PAYOUT);

        (, uint16 active) = _counts(poolId);
        assertEq(active, 1);
        usdc.mint(stranger, BOND);
        vm.startPrank(stranger);
        usdc.approve(address(pool), BOND);
        pool.open(poolId);
        vm.stopPrank();
        (, active) = _counts(poolId);
        assertEq(active, 2);
    }

    function test_expiredWithDeliverable_bondBackToWhitehat() public {
        uint256 jobId = _openAndSubmit(alice);
        vm.warp(block.timestamp + DURATION);
        pool.release(jobId);
        assertEq(uint8(escrow.getJob(jobId).status), uint8(IAgenticCommerce.JobStatus.Expired));
        assertEq(pool.claimable(alice), BOND);
        assertEq(_funds(poolId), 2 * PAYOUT);
    }

    function test_expiredWithoutDeliverable_burnsBond() public {
        vm.prank(alice);
        uint256 jobId = pool.open(poolId);
        vm.warp(block.timestamp + DURATION);
        pool.release(jobId);
        assertEq(pool.burnedBonds(), BOND);
    }

    function test_release_refusals() public {
        vm.expectRevert(BountyPool.UnknownEntry.selector);
        pool.release(42);

        uint256 jobId = _openAndSubmit(alice);
        vm.expectRevert(BountyPool.NotSettled.selector);
        pool.release(jobId);

        _verdict(jobId, true);
        pool.release(jobId);
        vm.expectRevert(BountyPool.AlreadyReleased.selector);
        pool.release(jobId);
    }

    function test_winnersCap_neverPaysMoreThanDeposited() public {
        uint256 j1 = _openAndSubmit(alice);
        _verdict(j1, true);
        pool.release(j1);
        uint256 j2 = _openAndSubmit(bob);
        _verdict(j2, true);
        pool.release(j2);

        vm.prank(stranger);
        vm.expectRevert(BountyPool.NoSlotAvailable.selector);
        pool.open(poolId);
        assertEq(_funds(poolId), 0);
    }

    function test_release_afterPaymentAndExpiryStaysAWin() public {
        uint256 jobId = _openAndSubmit(alice);
        _verdict(jobId, true);
        vm.warp(block.timestamp + DURATION + 1);
        pool.release(jobId);
        (uint16 winners, uint16 active) = _counts(poolId);
        assertEq(winners, 1);
        assertEq(active, 0);
        assertEq(pool.claimable(alice), BOND);
        assertEq(_funds(poolId), PAYOUT);
    }

    function test_twoPools_keepTheirFundsApart() public {
        uint256 second = _createPool(1);
        assertEq(second, poolId + 1);
        assertEq(_funds(poolId), 2 * PAYOUT);
        assertEq(_funds(second), PAYOUT);
        (address firstOwner, bytes32 firstSpec,,,,,,,,) = pool.pools(poolId);
        assertEq(firstOwner, owner);
        assertEq(firstSpec, SPEC);

        vm.prank(alice);
        uint256 jobId = pool.open(second);
        assertEq(_funds(second), 0);
        assertEq(_funds(poolId), 2 * PAYOUT);
        (uint256 entryPool,,,) = pool.entries(jobId);
        assertEq(entryPool, second);

        vm.prank(bob);
        vm.expectRevert(BountyPool.NoSlotAvailable.selector);
        pool.open(second);
        vm.prank(bob);
        pool.open(poolId);
    }

    function test_createPool_refusesShortPullToken() public {
        FeeOnTransferToken fee = new FeeOnTransferToken();
        AgenticEscrow feeEscrow = new AgenticEscrow(IERC20(address(fee)));
        BountyPool feePool = new BountyPool(feeEscrow, address(evaluator));
        fee.mint(owner, PAYOUT);
        vm.startPrank(owner);
        fee.approve(address(feePool), PAYOUT);
        vm.expectRevert(BountyPool.TransferAmountMismatch.selector);
        feePool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, 0);
        vm.stopPrank();
    }

    function test_open_evaluatorCannotEnter() public {
        vm.prank(address(evaluator));
        vm.expectRevert(BountyPool.Unauthorized.selector);
        pool.open(poolId);
    }

    function test_open_lastSecondBeforeEndAllowed() public {
        vm.warp(endTime - 1);
        vm.prank(alice);
        pool.open(poolId);
    }

    function test_withdraw_atEndTimeAllowed() public {
        vm.warp(endTime);
        vm.prank(owner);
        pool.withdraw(poolId);
        assertEq(_funds(poolId), 0);
    }

    function testFuzz_withdraw_strangerRefused(address caller) public {
        vm.assume(caller != owner);
        vm.warp(endTime);
        vm.prank(caller);
        vm.expectRevert(BountyPool.Unauthorized.selector);
        pool.withdraw(poolId);
    }

    // --- withdraw and claim ---

    function test_withdraw_onlyOwnerAfterEndAndOnlyFreeFunds() public {
        uint256 jobId = _openAndSubmit(alice);

        vm.prank(owner);
        vm.expectRevert(BountyPool.PoolStillOpen.selector);
        pool.withdraw(poolId);

        vm.warp(endTime);
        vm.prank(stranger);
        vm.expectRevert(BountyPool.Unauthorized.selector);
        pool.withdraw(poolId);

        uint256 before = usdc.balanceOf(owner);
        vm.prank(owner);
        pool.withdraw(poolId);
        assertEq(usdc.balanceOf(owner), before + PAYOUT, "the open job keeps its reward");

        _verdict(jobId, true);
        assertEq(usdc.balanceOf(escrow.getJob(jobId).provider), 100 * PAYOUT - BOND + PAYOUT);
    }

    function test_claim_nothingReverts() public {
        vm.prank(stranger);
        vm.expectRevert(BountyPool.NothingToClaim.selector);
        pool.claim();
    }

    function test_blockedWhitehat_doesNotStallRelease() public {
        BlockingToken blk = new BlockingToken();
        AgenticEscrow blkEscrow = new AgenticEscrow(IERC20(address(blk)));
        address[] memory signers = new address[](1);
        signers[0] = signer;
        BlindEvaluator blkEval = new BlindEvaluator(blkEscrow, signers, 1);
        BountyPool blkPool = new BountyPool(blkEscrow, address(blkEval));
        blk.mint(owner, PAYOUT);
        blk.mint(alice, BOND);
        vm.prank(owner);
        blk.approve(address(blkPool), PAYOUT);
        vm.prank(alice);
        blk.approve(address(blkPool), BOND);
        vm.prank(owner);
        uint256 id = blkPool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, BOND);

        vm.startPrank(alice);
        uint256 jobId = blkPool.open(id);
        blkEscrow.submit(jobId, POC, "");
        vm.stopPrank();

        blk.setBlocked(alice, true);
        vm.warp(block.timestamp + DURATION);
        blkPool.release(jobId);
        assertEq(blkPool.claimable(alice), BOND);
        (,,,, uint256 funds,,,,,) = blkPool.pools(id);
        assertEq(funds, PAYOUT);
    }

    function test_constructor_rejectsZeroAddresses() public {
        try new BountyPool(escrow, address(0)) {
            fail();
        } catch (bytes memory err) {
            assertEq(bytes4(err), BountyPool.ZeroAddress.selector);
        }
        try new BountyPool(AgenticEscrow(address(0)), address(evaluator)) {
            fail();
        } catch (bytes memory err) {
            assertEq(bytes4(err), BountyPool.ZeroAddress.selector);
        }
    }
}
