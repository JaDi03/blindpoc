// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {AgenticEscrow} from "../src/AgenticEscrow.sol";
import {BlindEvaluator} from "../src/BlindEvaluator.sol";
import {BountyPool} from "../src/BountyPool.sol";
import {IAgenticCommerce} from "../src/interfaces/IAgenticCommerce.sol";
import {MockUSDC} from "./mocks/MockUSDC.sol";
import {BlockingToken} from "./mocks/BlockingToken.sol";
import {FeeOnTransferToken} from "./mocks/FeeOnTransferToken.sol";
import {ReentrantToken} from "./mocks/ReentrantToken.sol";

contract ToggleFeeToken is ERC20 {
    bool public takeFee;

    constructor() ERC20("Toggle Fee", "TGL") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function setTakeFee(bool active) external {
        takeFee = active;
    }

    function _update(address from, address to, uint256 value) internal override {
        if (takeFee && from != address(0) && to != address(0)) {
            uint256 fee = value / 100;
            super._update(from, address(0), fee);
            value -= fee;
        }
        super._update(from, to, value);
    }
}

contract BountyPoolTest is Test {
    AgenticEscrow internal escrow;
    BlindEvaluator internal evaluator;
    BountyPool internal pool;
    MockUSDC internal usdc;

    address internal owner = makeAddr("owner");
    address internal admin = makeAddr("admin");
    address internal signer = makeAddr("signer");
    address internal signerPayout = makeAddr("signerPayout");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal stranger = makeAddr("stranger");

    uint256 internal constant PAYOUT = 1_000_000;
    uint256 internal constant BOND = 100_000;
    uint256 internal constant EVAL_FEE = 50_000;
    uint256 internal constant DURATION = 1 hours;
    uint256 internal constant DELAY = 10 minutes;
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
        address[] memory payouts = new address[](1);
        payouts[0] = signerPayout;
        evaluator = new BlindEvaluator(escrow, signers, payouts, 1, admin, DELAY);
        pool = new BountyPool(escrow, evaluator);

        address[4] memory funded = [owner, alice, bob, stranger];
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
        id = pool.createPool(
            SPEC,
            "morse://spec",
            PAYOUT,
            maxWinners,
            endTime,
            DURATION,
            BOND,
            EVAL_FEE,
            EVAL_FEE * maxWinners
        );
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
        (,,,,, funds,,,,,,) = pool.pools(id);
    }

    function _feeFunds(uint256 id) internal view returns (uint256 feeFunds) {
        (,,,,,, feeFunds,,,,,) = pool.pools(id);
    }

    function _counts(uint256 id) internal view returns (uint16 winners, uint16 active) {
        (,,,,,,,,,, winners, active) = pool.pools(id);
    }

    function _threeSignerSystem()
        internal
        returns (
            BlindEvaluator multiEval,
            BountyPool multiPool,
            address[3] memory signers,
            address[3] memory payouts
        )
    {
        signers = [makeAddr("ms1"), makeAddr("ms2"), makeAddr("ms3")];
        payouts = [makeAddr("mp1"), makeAddr("mp2"), makeAddr("mp3")];
        address[] memory sList = new address[](3);
        address[] memory pList = new address[](3);
        for (uint256 i = 0; i < 3; ++i) {
            sList[i] = signers[i];
            pList[i] = payouts[i];
        }
        multiEval = new BlindEvaluator(escrow, sList, pList, 2, admin, DELAY);
        multiPool = new BountyPool(escrow, multiEval);
        vm.prank(owner);
        usdc.approve(address(multiPool), type(uint256).max);
        vm.prank(alice);
        usdc.approve(address(multiPool), type(uint256).max);
        vm.prank(bob);
        usdc.approve(address(multiPool), type(uint256).max);
    }

    // --- creation ---

    function test_createPool_depositsRewardsAndFees() public view {
        assertEq(usdc.balanceOf(address(pool)), 2 * PAYOUT + 2 * EVAL_FEE);
        assertEq(_funds(poolId), 2 * PAYOUT);
        assertEq(_feeFunds(poolId), 2 * EVAL_FEE);
    }

    function test_createPool_rejectsBadParams() public {
        vm.startPrank(owner);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(bytes32(0), "", PAYOUT, 1, endTime, DURATION, BOND, 0, 0);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", 0, 1, endTime, DURATION, BOND, 0, 0);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 0, endTime, DURATION, BOND, 0, 0);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 101, endTime, DURATION, BOND, 0, 0);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 1, block.timestamp, DURATION, BOND, 0, 0);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 1, endTime, 29 minutes, BOND, 0, 0);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 1, endTime, 31 days, BOND, 0, 0);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, string(new bytes(257)), PAYOUT, 1, endTime, DURATION, BOND, 0, 0);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 2, endTime, DURATION, BOND, EVAL_FEE, 2 * EVAL_FEE - 1);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, 0, 0, 1);
        vm.stopPrank();

        vm.prank(address(evaluator));
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, 0, 0, 0);

        // zero evaluationFee with zero feeBudget and zero bond is allowed
        vm.prank(owner);
        uint256 freeId = pool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, 0, 0, 0);
        assertEq(_feeFunds(freeId), 0);
    }

    function test_createPool_requiresBondAtLeastEvaluationFee() public {
        vm.startPrank(owner);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, EVAL_FEE - 1, EVAL_FEE, EVAL_FEE);

        uint256 id =
            pool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, EVAL_FEE, EVAL_FEE, EVAL_FEE);
        vm.stopPrank();
        assertEq(_feeFunds(id), EVAL_FEE);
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
        assertEq(_feeFunds(poolId), EVAL_FEE);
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

    // --- outcomes & evaluation fees ---

    function test_pass_paysWhitehatBondAndEvaluationFee() public {
        uint256 jobId = _openAndSubmit(alice);
        uint256 before = usdc.balanceOf(alice);
        _verdict(jobId, true);
        assertEq(usdc.balanceOf(alice), before + PAYOUT);

        pool.release(jobId);
        (uint16 winners, uint16 active) = _counts(poolId);
        assertEq(winners, 1);
        assertEq(active, 0);
        assertEq(pool.claimable(alice), BOND);
        assertEq(pool.claimable(signerPayout), EVAL_FEE);
        assertEq(pool.claimable(signer), 0, "ephemeral signer key never receives fees");

        vm.prank(alice);
        pool.claim();
        assertEq(usdc.balanceOf(alice), before + PAYOUT + BOND);

        vm.prank(signerPayout);
        pool.claim();
        assertEq(usdc.balanceOf(signerPayout), EVAL_FEE);
    }

    function test_fail_returnsRewardBurnsBondAndPaysEvaluatorFee() public {
        uint256 jobId = _openAndSubmit(alice);
        _verdict(jobId, false);
        pool.release(jobId);
        assertEq(_funds(poolId), 2 * PAYOUT);
        assertEq(_feeFunds(poolId), EVAL_FEE);
        assertEq(pool.burnedBonds(), BOND);
        assertEq(pool.claimable(owner), 0, "the owner never earns from a rejection");
        assertEq(pool.claimable(alice), 0);
        assertEq(pool.claimable(signerPayout), EVAL_FEE);
    }

    function test_fee_sameForPassAndRejectAndOnlyMajorityVotersPaid() public {
        (
            BlindEvaluator multiEval,
            BountyPool multiPool,
            address[3] memory signers,
            address[3] memory payouts
        ) = _threeSignerSystem();

        vm.prank(owner);
        uint256 id = multiPool.createPool(
            SPEC, "", PAYOUT, 2, endTime, DURATION, BOND, EVAL_FEE, 2 * EVAL_FEE
        );

        // pass job: s1 dissents (false), s2 and s3 vote true -> only p2 and p3 split fee
        vm.startPrank(alice);
        uint256 jPass = multiPool.open(id);
        escrow.submit(jPass, POC, "");
        vm.stopPrank();
        vm.prank(signers[0]);
        multiEval.vote(jPass, false, VERDICT);
        vm.prank(signers[1]);
        multiEval.vote(jPass, true, VERDICT);
        vm.prank(signers[2]);
        multiEval.vote(jPass, true, VERDICT);
        multiPool.release(jPass);

        assertEq(multiPool.claimable(payouts[0]), 0);
        assertEq(multiPool.claimable(payouts[1]), EVAL_FEE / 2);
        assertEq(multiPool.claimable(payouts[2]), EVAL_FEE / 2);

        // reject job: s1 and s2 vote false, s3 does not vote -> p1 and p2 earn same share
        vm.startPrank(bob);
        uint256 jFail = multiPool.open(id);
        escrow.submit(jFail, POC, "");
        vm.stopPrank();
        vm.prank(signers[0]);
        multiEval.vote(jFail, false, VERDICT);
        vm.prank(signers[1]);
        multiEval.vote(jFail, false, VERDICT);
        multiPool.release(jFail);

        assertEq(multiPool.claimable(payouts[0]), EVAL_FEE / 2);
        assertEq(multiPool.claimable(payouts[1]), EVAL_FEE);
        assertEq(multiPool.claimable(payouts[2]), EVAL_FEE / 2);
    }

    function test_unsubmitted_burnsBondFreesSlotAndRefundsFee() public {
        vm.prank(alice);
        uint256 jobId = pool.open(poolId);
        vm.prank(bob);
        pool.open(poolId);

        vm.warp(block.timestamp + evaluator.SUBMIT_GRACE());
        evaluator.rejectUnsubmitted(jobId);
        pool.release(jobId);

        assertEq(pool.burnedBonds(), BOND);
        assertEq(pool.claimable(owner), 0);
        assertEq(pool.claimable(signerPayout), 0);
        assertEq(_funds(poolId), PAYOUT);
        assertEq(_feeFunds(poolId), EVAL_FEE);

        (, uint16 active) = _counts(poolId);
        assertEq(active, 1);
        vm.prank(stranger);
        pool.open(poolId);
        (, active) = _counts(poolId);
        assertEq(active, 2);
    }

    function test_expiredWithDeliverable_bondBackAndFeeRefunded() public {
        uint256 jobId = _openAndSubmit(alice);
        vm.warp(block.timestamp + DURATION);
        pool.release(jobId);
        assertEq(uint8(escrow.getJob(jobId).status), uint8(IAgenticCommerce.JobStatus.Expired));
        assertEq(pool.claimable(alice), BOND);
        assertEq(pool.claimable(signerPayout), 0);
        assertEq(_funds(poolId), 2 * PAYOUT);
        assertEq(_feeFunds(poolId), 2 * EVAL_FEE);
    }

    function test_expiredWithoutDeliverable_burnsBondAndRefundsFee() public {
        vm.prank(alice);
        uint256 jobId = pool.open(poolId);
        vm.warp(block.timestamp + DURATION);
        pool.release(jobId);
        assertEq(pool.burnedBonds(), BOND);
        assertEq(_feeFunds(poolId), 2 * EVAL_FEE);
    }

    function test_fee_exhaustedAndTopUpFees() public {
        vm.prank(owner);
        uint256 id =
            pool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, BOND, EVAL_FEE, EVAL_FEE);

        uint256 j1;
        vm.startPrank(alice);
        j1 = pool.open(id);
        escrow.submit(j1, POC, "");
        vm.stopPrank();
        _verdict(j1, false);
        pool.release(j1);

        assertEq(_feeFunds(id), 0);
        assertEq(_funds(id), PAYOUT);

        vm.prank(bob);
        vm.expectRevert(BountyPool.NoFeeFunds.selector);
        pool.open(id);

        vm.prank(stranger);
        pool.topUpFees(id, EVAL_FEE);
        assertEq(_feeFunds(id), EVAL_FEE);

        vm.prank(bob);
        uint256 j2 = pool.open(id);
        assertEq(_feeFunds(id), 0);
        assertEq(escrow.getJob(j2).provider, bob);
    }

    function test_topUpFees_refusals() public {
        vm.expectRevert(BountyPool.InvalidPool.selector);
        pool.topUpFees(99, EVAL_FEE);

        vm.prank(owner);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.topUpFees(poolId, 0);

        vm.prank(owner);
        uint256 freeId = pool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, 0, 0, 0);
        vm.prank(owner);
        vm.expectRevert(BountyPool.InvalidParams.selector);
        pool.topUpFees(freeId, 100);

        vm.warp(endTime);
        vm.prank(owner);
        vm.expectRevert(BountyPool.PoolClosed.selector);
        pool.topUpFees(poolId, EVAL_FEE);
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
        assertEq(_feeFunds(poolId), 0);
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
        assertEq(pool.claimable(signerPayout), EVAL_FEE);
        assertEq(_funds(poolId), PAYOUT);
    }

    function test_twoPools_keepTheirFundsAndFeesApart() public {
        uint256 second = _createPool(1);
        assertEq(second, poolId + 1);
        assertEq(_funds(poolId), 2 * PAYOUT);
        assertEq(_feeFunds(poolId), 2 * EVAL_FEE);
        assertEq(_funds(second), PAYOUT);
        assertEq(_feeFunds(second), EVAL_FEE);
        (address firstOwner, bytes32 firstSpec,,,,,,,,,,) = pool.pools(poolId);
        assertEq(firstOwner, owner);
        assertEq(firstSpec, SPEC);

        vm.prank(alice);
        uint256 jobId = pool.open(second);
        assertEq(_funds(second), 0);
        assertEq(_feeFunds(second), 0);
        assertEq(_funds(poolId), 2 * PAYOUT);
        assertEq(_feeFunds(poolId), 2 * EVAL_FEE);
        (uint256 entryPool,,,,) = pool.entries(jobId);
        assertEq(entryPool, second);

        vm.prank(bob);
        vm.expectRevert(BountyPool.NoSlotAvailable.selector);
        pool.open(second);
        vm.prank(bob);
        pool.open(poolId);
    }

    function test_shortPullToken_refusedInCreateOpenAndTopUp() public {
        FeeOnTransferToken feeTok = new FeeOnTransferToken();
        AgenticEscrow feeEscrow = new AgenticEscrow(IERC20(address(feeTok)));
        address[] memory signers = new address[](1);
        signers[0] = signer;
        address[] memory payouts = new address[](1);
        payouts[0] = signerPayout;
        BlindEvaluator feeEval = new BlindEvaluator(feeEscrow, signers, payouts, 1, admin, DELAY);
        BountyPool feePool = new BountyPool(feeEscrow, feeEval);

        feeTok.mint(owner, 10 * PAYOUT);
        vm.startPrank(owner);
        feeTok.approve(address(feePool), type(uint256).max);
        vm.expectRevert(BountyPool.TransferAmountMismatch.selector);
        feePool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, 0, 0, 0);
        vm.stopPrank();

        // create a pool while transfers are 1:1, then enable transfer fee to test open & topUpFees
        ToggleFeeToken tgl = new ToggleFeeToken();
        AgenticEscrow tglEscrow = new AgenticEscrow(IERC20(address(tgl)));
        BlindEvaluator tglEval = new BlindEvaluator(tglEscrow, signers, payouts, 1, admin, DELAY);
        BountyPool tglPool = new BountyPool(tglEscrow, tglEval);
        tgl.mint(owner, PAYOUT + EVAL_FEE);
        tgl.mint(alice, BOND);
        tgl.mint(stranger, EVAL_FEE);
        vm.prank(owner);
        tgl.approve(address(tglPool), type(uint256).max);
        vm.prank(alice);
        tgl.approve(address(tglPool), type(uint256).max);
        vm.prank(stranger);
        tgl.approve(address(tglPool), type(uint256).max);
        vm.prank(owner);
        uint256 tglPoolId =
            tglPool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, BOND, EVAL_FEE, EVAL_FEE);

        tgl.setTakeFee(true);
        vm.prank(alice);
        vm.expectRevert(BountyPool.TransferAmountMismatch.selector);
        tglPool.open(tglPoolId);

        vm.prank(stranger);
        vm.expectRevert(BountyPool.TransferAmountMismatch.selector);
        tglPool.topUpFees(tglPoolId, EVAL_FEE);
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

    function test_withdraw_atEndTimeReturnsRewardsAndFees() public {
        vm.warp(endTime);
        uint256 before = usdc.balanceOf(owner);
        vm.prank(owner);
        pool.withdraw(poolId);
        assertEq(_funds(poolId), 0);
        assertEq(_feeFunds(poolId), 0);
        assertEq(usdc.balanceOf(owner), before + 2 * PAYOUT + 2 * EVAL_FEE);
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
        assertEq(
            usdc.balanceOf(owner),
            before + PAYOUT + EVAL_FEE,
            "the open job keeps its reward and fee"
        );

        _verdict(jobId, true);
        assertEq(usdc.balanceOf(escrow.getJob(jobId).provider), 100 * PAYOUT - BOND + PAYOUT);
    }

    function test_claim_nothingReverts() public {
        vm.prank(stranger);
        vm.expectRevert(BountyPool.NothingToClaim.selector);
        pool.claim();
    }

    function test_claim_reentrantTokenBlocked() public {
        ReentrantToken reTok = new ReentrantToken();
        AgenticEscrow reEscrow = new AgenticEscrow(IERC20(address(reTok)));
        address[] memory signers = new address[](1);
        signers[0] = signer;
        address[] memory payouts = new address[](1);
        payouts[0] = signerPayout;
        BlindEvaluator reEval = new BlindEvaluator(reEscrow, signers, payouts, 1, admin, DELAY);
        BountyPool rePool = new BountyPool(reEscrow, reEval);

        reTok.mint(owner, PAYOUT + EVAL_FEE);
        reTok.mint(alice, BOND);
        vm.prank(owner);
        reTok.approve(address(rePool), type(uint256).max);
        vm.prank(alice);
        reTok.approve(address(rePool), type(uint256).max);

        vm.prank(owner);
        uint256 id =
            rePool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, BOND, EVAL_FEE, EVAL_FEE);
        vm.startPrank(alice);
        uint256 jobId = rePool.open(id);
        reEscrow.submit(jobId, POC, "");
        vm.stopPrank();
        vm.prank(signer);
        reEval.vote(jobId, true, VERDICT);
        rePool.release(jobId);

        reTok.arm(address(rePool), signerPayout);
        vm.prank(signerPayout);
        vm.expectRevert(ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        rePool.claim();
    }

    function test_blockedWhitehatAndBlockedPayout_doNotStallRelease() public {
        BlockingToken blk = new BlockingToken();
        AgenticEscrow blkEscrow = new AgenticEscrow(IERC20(address(blk)));
        address[] memory signers = new address[](1);
        signers[0] = signer;
        address[] memory payouts = new address[](1);
        payouts[0] = signerPayout;
        BlindEvaluator blkEval = new BlindEvaluator(blkEscrow, signers, payouts, 1, admin, DELAY);
        BountyPool blkPool = new BountyPool(blkEscrow, blkEval);

        blk.mint(owner, PAYOUT + EVAL_FEE);
        blk.mint(alice, BOND);
        vm.prank(owner);
        blk.approve(address(blkPool), type(uint256).max);
        vm.prank(alice);
        blk.approve(address(blkPool), type(uint256).max);
        vm.prank(owner);
        uint256 id =
            blkPool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, BOND, EVAL_FEE, EVAL_FEE);

        vm.startPrank(alice);
        uint256 jobId = blkPool.open(id);
        blkEscrow.submit(jobId, POC, "");
        vm.stopPrank();

        blk.setBlocked(signerPayout, true);
        vm.prank(signer);
        blkEval.vote(jobId, false, VERDICT);
        blkPool.release(jobId);

        assertEq(blkPool.claimable(signerPayout), EVAL_FEE);
        (,,,,, uint256 funds, uint256 feeFunds,,,,,) = blkPool.pools(id);
        assertEq(funds, PAYOUT);
        assertEq(feeFunds, 0);

        // blocked payout fails only on its own claim, without stalling release
        vm.prank(signerPayout);
        vm.expectRevert(abi.encodeWithSelector(BlockingToken.Blocked.selector, signerPayout));
        blkPool.claim();
    }

    function test_constructor_rejectsZeroAddressesAndEscrowMismatch() public {
        try new BountyPool(escrow, BlindEvaluator(address(0))) {
            fail();
        } catch (bytes memory err) {
            assertEq(bytes4(err), BountyPool.ZeroAddress.selector);
        }
        try new BountyPool(AgenticEscrow(address(0)), evaluator) {
            fail();
        } catch (bytes memory err) {
            assertEq(bytes4(err), BountyPool.ZeroAddress.selector);
        }

        AgenticEscrow otherEscrow = new AgenticEscrow(IERC20(address(usdc)));
        address[] memory signers = new address[](1);
        signers[0] = signer;
        address[] memory payouts = new address[](1);
        payouts[0] = signerPayout;
        BlindEvaluator otherEval =
            new BlindEvaluator(otherEscrow, signers, payouts, 1, admin, DELAY);
        try new BountyPool(escrow, otherEval) {
            fail();
        } catch (bytes memory err) {
            assertEq(bytes4(err), BountyPool.EscrowMismatch.selector);
        }
    }

    function testFuzz_feeSplitExact(uint64 rawFee, bool pass) public {
        uint256 fee = bound(rawFee, 1, 1_000_000_000);
        (
            BlindEvaluator multiEval,
            BountyPool multiPool,
            address[3] memory signers,
            address[3] memory payouts
        ) = _threeSignerSystem();

        usdc.mint(owner, PAYOUT + fee);
        usdc.mint(alice, fee);
        vm.prank(owner);
        uint256 id = multiPool.createPool(SPEC, "", PAYOUT, 1, endTime, DURATION, fee, fee, fee);

        vm.startPrank(alice);
        uint256 jobId = multiPool.open(id);
        escrow.submit(jobId, POC, "");
        vm.stopPrank();

        vm.prank(signers[0]);
        multiEval.vote(jobId, !pass, VERDICT);
        vm.prank(signers[1]);
        multiEval.vote(jobId, pass, VERDICT);
        vm.prank(signers[2]);
        multiEval.vote(jobId, pass, VERDICT);
        multiPool.release(jobId);

        uint256 c0 = multiPool.claimable(payouts[0]);
        uint256 c1 = multiPool.claimable(payouts[1]);
        uint256 c2 = multiPool.claimable(payouts[2]);
        assertEq(c0, 0);
        assertEq(c1 + c2, fee);
        assertEq(c1, fee / 2 + (fee % 2));
        assertEq(c2, fee / 2);
    }
}
