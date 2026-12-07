// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {AgenticEscrow} from "../src/AgenticEscrow.sol";
import {IAgenticCommerce} from "../src/interfaces/IAgenticCommerce.sol";
import {MockUSDC} from "./mocks/MockUSDC.sol";
import {FeeOnTransferToken} from "./mocks/FeeOnTransferToken.sol";
import {BlockingToken} from "./mocks/BlockingToken.sol";

contract AgenticEscrowTest is Test {
    AgenticEscrow internal escrow;
    MockUSDC internal usdc;

    address internal client = makeAddr("client");
    address internal provider = makeAddr("provider");
    address internal evaluator = makeAddr("evaluator");
    address internal stranger = makeAddr("stranger");

    uint256 internal constant BUDGET = 1_000_000;
    bytes32 internal constant DELIVERABLE = keccak256("deliverable");
    bytes32 internal constant REASON = keccak256("reason");

    function setUp() public {
        vm.warp(1_800_000_000);
        usdc = new MockUSDC();
        escrow = new AgenticEscrow(IERC20(address(usdc)));
        usdc.mint(client, 100 * BUDGET);
        vm.prank(client);
        usdc.approve(address(escrow), type(uint256).max);
    }

    function _create() internal returns (uint256 jobId) {
        vm.prank(client);
        jobId = escrow.createJob(provider, evaluator, block.timestamp + 1 days, "job", address(0));
    }

    function _funded() internal returns (uint256 jobId) {
        jobId = _create();
        vm.startPrank(client);
        escrow.setBudget(jobId, BUDGET, "");
        escrow.fund(jobId, BUDGET, "");
        vm.stopPrank();
    }

    function _submitted() internal returns (uint256 jobId) {
        jobId = _funded();
        vm.prank(provider);
        escrow.submit(jobId, DELIVERABLE, "");
    }

    function _status(uint256 jobId) internal view returns (IAgenticCommerce.JobStatus) {
        return escrow.getJob(jobId).status;
    }

    // --- creation ---

    function test_createJob_storesRoles() public {
        uint256 jobId = _create();
        IAgenticCommerce.Job memory job = escrow.getJob(jobId);
        assertEq(job.id, 1);
        assertEq(job.client, client);
        assertEq(job.provider, provider);
        assertEq(job.evaluator, evaluator);
        assertEq(uint8(job.status), uint8(IAgenticCommerce.JobStatus.Open));
    }

    function test_createJob_rejectsBadInput() public {
        vm.startPrank(client);
        vm.expectRevert(AgenticEscrow.ZeroAddress.selector);
        escrow.createJob(provider, address(0), block.timestamp + 1, "", address(0));
        vm.expectRevert(AgenticEscrow.ExpiryInPast.selector);
        escrow.createJob(provider, evaluator, block.timestamp, "", address(0));
        vm.expectRevert(AgenticEscrow.HooksNotSupported.selector);
        escrow.createJob(provider, evaluator, block.timestamp + 1, "", address(1));
        vm.expectRevert(AgenticEscrow.DescriptionTooLong.selector);
        escrow.createJob(
            provider, evaluator, block.timestamp + 1, string(new bytes(257)), address(0)
        );
        vm.stopPrank();
    }

    function test_getJob_unknownReverts() public {
        vm.expectRevert(AgenticEscrow.InvalidJob.selector);
        escrow.getJob(7);
    }

    // --- provider and budget ---

    function test_setProvider_onlyClientOnceWhenEmpty() public {
        vm.prank(client);
        uint256 jobId =
            escrow.createJob(address(0), evaluator, block.timestamp + 1 days, "", address(0));

        vm.prank(stranger);
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.setProvider(jobId, provider, "");

        vm.startPrank(client);
        escrow.setProvider(jobId, provider, "");
        vm.expectRevert(AgenticEscrow.ProviderAlreadySet.selector);
        escrow.setProvider(jobId, stranger, "");
        vm.stopPrank();
    }

    function test_fund_requiresProvider() public {
        vm.startPrank(client);
        uint256 jobId =
            escrow.createJob(address(0), evaluator, block.timestamp + 1 days, "", address(0));
        escrow.setBudget(jobId, BUDGET, "");
        vm.expectRevert(AgenticEscrow.ProviderNotSet.selector);
        escrow.fund(jobId, BUDGET, "");
        vm.stopPrank();
    }

    function test_setBudget_clientOrProviderOnly() public {
        uint256 jobId = _create();
        vm.prank(provider);
        escrow.setBudget(jobId, 5, "");
        vm.prank(client);
        escrow.setBudget(jobId, 6, "");
        vm.prank(stranger);
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.setBudget(jobId, 7, "");
        assertEq(escrow.getJob(jobId).budget, 6);
    }

    function test_fund_providerCannotRaiseBudgetUnderTheClient() public {
        uint256 jobId = _create();
        vm.prank(client);
        escrow.setBudget(jobId, BUDGET, "");
        // provider front-runs the funding with a higher budget
        vm.prank(provider);
        escrow.setBudget(jobId, 50 * BUDGET, "");

        vm.prank(client);
        vm.expectRevert(
            abi.encodeWithSelector(AgenticEscrow.BudgetMismatch.selector, BUDGET, 50 * BUDGET)
        );
        escrow.fund(jobId, BUDGET, "");
        assertEq(usdc.balanceOf(address(escrow)), 0);
    }

    function test_fund_rejectsZeroBudgetStrangerAndExpired() public {
        uint256 jobId = _create();
        vm.prank(client);
        vm.expectRevert(AgenticEscrow.ZeroBudget.selector);
        escrow.fund(jobId, 0, "");

        vm.prank(client);
        escrow.setBudget(jobId, BUDGET, "");
        vm.prank(stranger);
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.fund(jobId, BUDGET, "");

        vm.warp(block.timestamp + 1 days);
        vm.prank(client);
        vm.expectRevert(AgenticEscrow.JobExpiredAlready.selector);
        escrow.fund(jobId, BUDGET, "");
    }

    function test_fund_pullsExactBudget() public {
        uint256 jobId = _funded();
        assertEq(usdc.balanceOf(address(escrow)), BUDGET);
        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Funded));

        vm.prank(client);
        vm.expectRevert(AgenticEscrow.WrongStatus.selector);
        escrow.setBudget(jobId, 1, "");
    }

    function test_fund_refusesShortPullToken() public {
        FeeOnTransferToken fee = new FeeOnTransferToken();
        AgenticEscrow feeEscrow = new AgenticEscrow(IERC20(address(fee)));
        fee.mint(client, BUDGET);
        vm.startPrank(client);
        fee.approve(address(feeEscrow), BUDGET);
        uint256 jobId =
            feeEscrow.createJob(provider, evaluator, block.timestamp + 1 days, "", address(0));
        feeEscrow.setBudget(jobId, BUDGET, "");
        vm.expectRevert(AgenticEscrow.TransferAmountMismatch.selector);
        feeEscrow.fund(jobId, BUDGET, "");
        vm.stopPrank();
    }

    // --- submit ---

    function test_submit_onlyFundedJob() public {
        uint256 jobId = _create();
        vm.prank(provider);
        vm.expectRevert(AgenticEscrow.WrongStatus.selector);
        escrow.submit(jobId, DELIVERABLE, "");
    }

    function test_submit_onlyProviderBeforeExpiryNonEmpty() public {
        uint256 jobId = _funded();
        vm.prank(stranger);
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.submit(jobId, DELIVERABLE, "");

        vm.prank(provider);
        vm.expectRevert(AgenticEscrow.EmptyDeliverable.selector);
        escrow.submit(jobId, bytes32(0), "");

        vm.warp(block.timestamp + 1 days);
        vm.prank(provider);
        vm.expectRevert(AgenticEscrow.JobExpiredAlready.selector);
        escrow.submit(jobId, DELIVERABLE, "");
    }

    function test_submit_storesDeliverableOnce() public {
        uint256 jobId = _submitted();
        assertEq(escrow.getJob(jobId).deliverable, DELIVERABLE);
        vm.prank(provider);
        vm.expectRevert(AgenticEscrow.WrongStatus.selector);
        escrow.submit(jobId, keccak256("other"), "");
    }

    // --- settlement ---

    function test_complete_paysProviderOnlyByEvaluator() public {
        uint256 jobId = _submitted();
        vm.prank(client);
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.complete(jobId, REASON, "");

        vm.expectEmit(address(escrow));
        emit IAgenticCommerce.PaymentReleased(jobId, provider, BUDGET);
        vm.prank(evaluator);
        escrow.complete(jobId, REASON, "");

        assertEq(usdc.balanceOf(provider), BUDGET);
        assertEq(usdc.balanceOf(address(escrow)), 0);
        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Completed));
    }

    function test_complete_requiresSubmission() public {
        uint256 jobId = _funded();
        vm.prank(evaluator);
        vm.expectRevert(AgenticEscrow.WrongStatus.selector);
        escrow.complete(jobId, REASON, "");
    }

    function test_reject_openByClientWithoutTransfer() public {
        // another funded job keeps money in the escrow; rejecting an open one must not touch it
        uint256 other = _funded();
        uint256 jobId = _create();
        vm.prank(client);
        escrow.setBudget(jobId, BUDGET, "");
        uint256 clientBefore = usdc.balanceOf(client);

        vm.prank(evaluator);
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.reject(jobId, REASON, "");
        vm.prank(client);
        escrow.reject(jobId, REASON, "");

        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Rejected));
        assertEq(usdc.balanceOf(client), clientBefore);
        assertEq(usdc.balanceOf(address(escrow)), BUDGET);
        assertEq(uint8(_status(other)), uint8(IAgenticCommerce.JobStatus.Funded));
    }

    function test_reject_fundedOrSubmittedOnlyByEvaluatorRefundsClient() public {
        uint256 jobId = _submitted();
        uint256 before = usdc.balanceOf(client);
        vm.prank(client);
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.reject(jobId, REASON, "");

        vm.prank(evaluator);
        escrow.reject(jobId, REASON, "");
        assertEq(usdc.balanceOf(client), before + BUDGET);
        assertEq(usdc.balanceOf(address(escrow)), 0);

        vm.prank(evaluator);
        vm.expectRevert(AgenticEscrow.WrongStatus.selector);
        escrow.reject(jobId, REASON, "");
    }

    function test_claimRefund_anyoneAfterExpiry() public {
        uint256 jobId = _submitted();
        vm.prank(stranger);
        vm.expectRevert(AgenticEscrow.JobNotExpired.selector);
        escrow.claimRefund(jobId);

        uint256 before = usdc.balanceOf(client);
        vm.warp(block.timestamp + 1 days);
        vm.prank(stranger);
        escrow.claimRefund(jobId);
        assertEq(usdc.balanceOf(client), before + BUDGET);
        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Expired));

        vm.prank(evaluator);
        vm.expectRevert(AgenticEscrow.WrongStatus.selector);
        escrow.complete(jobId, REASON, "");
    }

    function test_claimRefund_notForOpenOrSettledJobs() public {
        uint256 open = _create();
        uint256 done = _submitted();
        vm.prank(evaluator);
        escrow.complete(done, REASON, "");
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(AgenticEscrow.WrongStatus.selector);
        escrow.claimRefund(open);
        vm.expectRevert(AgenticEscrow.WrongStatus.selector);
        escrow.claimRefund(done);
    }

    function test_blockedProvider_fundsReturnAfterExpiry() public {
        BlockingToken blk = new BlockingToken();
        AgenticEscrow blkEscrow = new AgenticEscrow(IERC20(address(blk)));
        blk.mint(client, BUDGET);
        vm.startPrank(client);
        blk.approve(address(blkEscrow), BUDGET);
        uint256 jobId =
            blkEscrow.createJob(provider, evaluator, block.timestamp + 1 days, "", address(0));
        blkEscrow.setBudget(jobId, BUDGET, "");
        blkEscrow.fund(jobId, BUDGET, "");
        vm.stopPrank();
        vm.prank(provider);
        blkEscrow.submit(jobId, DELIVERABLE, "");

        blk.setBlocked(provider, true);
        vm.prank(evaluator);
        vm.expectRevert(abi.encodeWithSelector(BlockingToken.Blocked.selector, provider));
        blkEscrow.complete(jobId, REASON, "");

        vm.warp(block.timestamp + 1 days);
        blkEscrow.claimRefund(jobId);
        assertEq(blk.balanceOf(client), BUDGET);
    }

    // --- deadline borders ---

    function test_deadlines_lastSecondStillAllowed() public {
        uint256 jobId = _create();
        uint256 expiry = escrow.getJob(jobId).expiredAt;
        vm.prank(client);
        escrow.setBudget(jobId, BUDGET, "");
        vm.warp(expiry - 1);
        vm.prank(client);
        escrow.fund(jobId, BUDGET, "");
        vm.prank(provider);
        escrow.submit(jobId, DELIVERABLE, "");
        vm.expectRevert(AgenticEscrow.JobNotExpired.selector);
        escrow.claimRefund(jobId);
        vm.warp(expiry);
        escrow.claimRefund(jobId);
        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Expired));
    }

    function test_createJob_expiryOneSecondAheadIsAccepted() public {
        vm.prank(client);
        uint256 jobId = escrow.createJob(provider, evaluator, block.timestamp + 1, "", address(0));
        assertEq(escrow.getJob(jobId).expiredAt, block.timestamp + 1);
        vm.prank(client);
        vm.expectRevert(AgenticEscrow.ExpiryInPast.selector);
        escrow.createJob(provider, evaluator, block.timestamp - 1, "", address(0));
    }

    function test_fund_recordsFundedAt() public {
        uint256 jobId = _funded();
        assertEq(escrow.getJob(jobId).fundedAt, block.timestamp);
    }

    // --- every caller but the role is refused ---

    function testFuzz_rolesCannotBeImpersonated(address caller) public {
        vm.assume(caller != client && caller != provider && caller != evaluator);
        uint256 open = _create();
        uint256 funded = _funded();
        uint256 submitted = _submitted();

        vm.startPrank(caller);
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.setBudget(open, 1, "");
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.reject(open, REASON, "");
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.submit(funded, DELIVERABLE, "");
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.reject(funded, REASON, "");
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.complete(submitted, REASON, "");
        vm.stopPrank();

        vm.prank(client);
        uint256 noProvider =
            escrow.createJob(address(0), evaluator, block.timestamp + 1 days, "", address(0));
        vm.startPrank(caller);
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.setProvider(noProvider, caller, "");
        vm.expectRevert(AgenticEscrow.Unauthorized.selector);
        escrow.fund(open, 0, "");
        vm.stopPrank();
    }

    // --- fuzz ---

    /// The escrow always holds exactly the budgets of funded or submitted jobs.
    function testFuzz_escrowHoldsOnlyLiveBudgets(uint96 a, uint96 b, uint8 outcome) public {
        uint256 amountA = bound(a, 1, 10 * BUDGET);
        uint256 amountB = bound(b, 1, 10 * BUDGET);
        vm.startPrank(client);
        uint256 jobA =
            escrow.createJob(provider, evaluator, block.timestamp + 1 days, "", address(0));
        uint256 jobB =
            escrow.createJob(provider, evaluator, block.timestamp + 1 days, "", address(0));
        escrow.setBudget(jobA, amountA, "");
        escrow.setBudget(jobB, amountB, "");
        escrow.fund(jobA, amountA, "");
        escrow.fund(jobB, amountB, "");
        vm.stopPrank();
        vm.prank(provider);
        escrow.submit(jobA, DELIVERABLE, "");

        uint256 clientBefore = usdc.balanceOf(client);
        uint8 choice = outcome % 3;
        if (choice == 0) {
            vm.prank(evaluator);
            escrow.complete(jobA, REASON, "");
            assertEq(usdc.balanceOf(provider), amountA);
        } else if (choice == 1) {
            vm.prank(evaluator);
            escrow.reject(jobA, REASON, "");
            assertEq(usdc.balanceOf(client), clientBefore + amountA);
        } else {
            vm.warp(block.timestamp + 1 days);
            escrow.claimRefund(jobA);
            assertEq(usdc.balanceOf(client), clientBefore + amountA);
        }
        assertEq(usdc.balanceOf(address(escrow)), amountB);
    }
}
