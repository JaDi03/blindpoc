// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {AgenticEscrow} from "../src/AgenticEscrow.sol";
import {BlindEvaluator} from "../src/BlindEvaluator.sol";
import {IAgenticCommerce} from "../src/interfaces/IAgenticCommerce.sol";
import {MockUSDC} from "./mocks/MockUSDC.sol";

contract BlindEvaluatorTest is Test {
    AgenticEscrow internal escrow;
    MockUSDC internal usdc;
    BlindEvaluator internal evaluator;

    address internal client = makeAddr("client");
    address internal provider = makeAddr("provider");
    address internal s1 = makeAddr("signer1");
    address internal s2 = makeAddr("signer2");
    address internal s3 = makeAddr("signer3");
    address internal stranger = makeAddr("stranger");

    uint256 internal constant BUDGET = 1_000_000;
    bytes32 internal constant VERDICT = keccak256("verdict");

    function setUp() public {
        vm.warp(1_800_000_000);
        usdc = new MockUSDC();
        escrow = new AgenticEscrow(IERC20(address(usdc)));
        address[] memory signers = new address[](3);
        signers[0] = s1;
        signers[1] = s2;
        signers[2] = s3;
        evaluator = new BlindEvaluator(escrow, signers, 2);
        usdc.mint(client, 100 * BUDGET);
        vm.prank(client);
        usdc.approve(address(escrow), type(uint256).max);
    }

    function _submittedJob(address jobEvaluator) internal returns (uint256 jobId) {
        vm.startPrank(client);
        jobId = escrow.createJob(provider, jobEvaluator, block.timestamp + 1 days, "", address(0));
        escrow.setBudget(jobId, BUDGET, "");
        escrow.fund(jobId, BUDGET, "");
        vm.stopPrank();
        vm.prank(provider);
        escrow.submit(jobId, keccak256("poc"), "");
    }

    function _signers(uint256 n) internal pure returns (address[] memory list) {
        list = new address[](n);
        for (uint256 i = 0; i < n; ++i) {
            list[i] = address(uint160(0x1000 + i));
        }
    }

    function _status(uint256 jobId) internal view returns (IAgenticCommerce.JobStatus) {
        return escrow.getJob(jobId).status;
    }

    // --- constructor ---

    function _expectDeployRevert(
        IAgenticCommerce escrow_,
        address[] memory signers,
        uint256 threshold,
        bytes4 selector
    ) internal {
        try new BlindEvaluator(escrow_, signers, threshold) {
            fail();
        } catch (bytes memory err) {
            assertEq(bytes4(err), selector);
        }
    }

    function test_constructor_requiresStrictMajority() public {
        _expectDeployRevert(escrow, _signers(4), 2, BlindEvaluator.InvalidThreshold.selector);
        _expectDeployRevert(escrow, _signers(3), 0, BlindEvaluator.InvalidThreshold.selector);
        _expectDeployRevert(escrow, _signers(3), 4, BlindEvaluator.InvalidThreshold.selector);
        _expectDeployRevert(escrow, _signers(3), 1, BlindEvaluator.InvalidThreshold.selector);
        _expectDeployRevert(escrow, _signers(2), 1, BlindEvaluator.InvalidThreshold.selector);
        assertEq(new BlindEvaluator(escrow, _signers(4), 3).threshold(), 3);
        assertEq(new BlindEvaluator(escrow, _signers(1), 1).signerCount(), 1);
    }

    function test_constructor_rejectsBadSignerSets() public {
        bytes4 invalid = BlindEvaluator.InvalidSignerSet.selector;
        _expectDeployRevert(escrow, new address[](0), 1, invalid);
        _expectDeployRevert(escrow, _signers(17), 9, invalid);

        address[] memory dup = new address[](2);
        dup[0] = s1;
        dup[1] = s1;
        _expectDeployRevert(escrow, dup, 2, invalid);
        _expectDeployRevert(escrow, new address[](1), 1, invalid);
        _expectDeployRevert(
            IAgenticCommerce(address(0)), _signers(1), 1, BlindEvaluator.ZeroAddress.selector
        );
        assertEq(new BlindEvaluator(escrow, _signers(16), 9).signerCount(), 16);
    }

    // --- voting ---

    function test_vote_majorityPassPaysProvider() public {
        uint256 jobId = _submittedJob(address(evaluator));
        vm.prank(s1);
        evaluator.vote(jobId, true, VERDICT);
        assertEq(usdc.balanceOf(provider), 0, "one vote must not pay");

        vm.expectEmit(address(evaluator));
        emit BlindEvaluator.Verdict(jobId, true, VERDICT);
        vm.prank(s2);
        evaluator.vote(jobId, true, VERDICT);

        assertEq(usdc.balanceOf(provider), BUDGET);
        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Completed));

        vm.prank(s3);
        vm.expectRevert(BlindEvaluator.WrongStatus.selector);
        evaluator.vote(jobId, true, VERDICT);
    }

    function test_vote_majorityFailRefundsClient() public {
        uint256 jobId = _submittedJob(address(evaluator));
        uint256 before = usdc.balanceOf(client);
        vm.prank(s1);
        evaluator.vote(jobId, false, VERDICT);
        vm.prank(s3);
        evaluator.vote(jobId, false, VERDICT);
        assertEq(usdc.balanceOf(client), before + BUDGET);
        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Rejected));
    }

    function test_vote_oneDissenterCannotBlockTheMajority() public {
        uint256 jobId = _submittedJob(address(evaluator));
        vm.prank(s1);
        evaluator.vote(jobId, false, VERDICT);
        vm.prank(s2);
        evaluator.vote(jobId, true, VERDICT);
        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Submitted));
        vm.prank(s3);
        evaluator.vote(jobId, true, VERDICT);
        assertEq(usdc.balanceOf(provider), BUDGET);
    }

    function test_vote_differentVerdictHashesDoNotAdd() public {
        uint256 jobId = _submittedJob(address(evaluator));
        vm.prank(s1);
        evaluator.vote(jobId, true, VERDICT);
        vm.prank(s2);
        evaluator.vote(jobId, true, keccak256("other trace"));
        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Submitted));
    }

    function test_vote_split_jobExpiresAndRefunds() public {
        uint256 jobId = _submittedJob(address(evaluator));
        vm.prank(s1);
        evaluator.vote(jobId, true, VERDICT);
        vm.prank(s2);
        evaluator.vote(jobId, false, VERDICT);
        vm.prank(s3);
        evaluator.vote(jobId, true, keccak256("third"));

        uint256 before = usdc.balanceOf(client);
        vm.warp(block.timestamp + 1 days);
        escrow.claimRefund(jobId);
        assertEq(usdc.balanceOf(client), before + BUDGET);
    }

    function test_vote_refusals() public {
        uint256 jobId = _submittedJob(address(evaluator));

        vm.prank(stranger);
        vm.expectRevert(BlindEvaluator.NotSigner.selector);
        evaluator.vote(jobId, true, VERDICT);

        vm.prank(s1);
        vm.expectRevert(BlindEvaluator.EmptyVerdict.selector);
        evaluator.vote(jobId, true, bytes32(0));

        vm.startPrank(s1);
        evaluator.vote(jobId, true, VERDICT);
        vm.expectRevert(BlindEvaluator.AlreadyVoted.selector);
        evaluator.vote(jobId, true, VERDICT);
        vm.stopPrank();
    }

    function test_vote_onlyJobsThatNameThisEvaluator() public {
        uint256 jobId = _submittedJob(makeAddr("someoneElse"));
        vm.prank(s1);
        vm.expectRevert(BlindEvaluator.NotEvaluator.selector);
        evaluator.vote(jobId, true, VERDICT);
    }

    function test_vote_notBeforeSubmission() public {
        vm.startPrank(client);
        uint256 jobId = escrow.createJob(
            provider, address(evaluator), block.timestamp + 1 days, "", address(0)
        );
        escrow.setBudget(jobId, BUDGET, "");
        escrow.fund(jobId, BUDGET, "");
        vm.stopPrank();
        vm.prank(s1);
        vm.expectRevert(BlindEvaluator.WrongStatus.selector);
        evaluator.vote(jobId, true, VERDICT);
    }

    function test_vote_afterRefundIsRefused() public {
        uint256 jobId = _submittedJob(address(evaluator));
        vm.warp(block.timestamp + 1 days);
        escrow.claimRefund(jobId);
        vm.prank(s1);
        vm.expectRevert(BlindEvaluator.WrongStatus.selector);
        evaluator.vote(jobId, true, VERDICT);
    }

    // --- unsubmitted jobs ---

    function test_rejectUnsubmitted_anyoneAfterGrace() public {
        vm.startPrank(client);
        uint256 jobId = escrow.createJob(
            provider, address(evaluator), block.timestamp + 1 days, "", address(0)
        );
        escrow.setBudget(jobId, BUDGET, "");
        escrow.fund(jobId, BUDGET, "");
        vm.stopPrank();
        uint256 before = usdc.balanceOf(client);

        vm.warp(block.timestamp + evaluator.SUBMIT_GRACE() - 1);
        vm.expectRevert(BlindEvaluator.GraceNotOver.selector);
        evaluator.rejectUnsubmitted(jobId);

        vm.warp(block.timestamp + 1);
        vm.prank(stranger);
        evaluator.rejectUnsubmitted(jobId);
        assertEq(usdc.balanceOf(client), before + BUDGET);
        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Rejected));
    }

    function test_rejectUnsubmitted_neverAfterSubmission() public {
        uint256 jobId = _submittedJob(address(evaluator));
        vm.warp(block.timestamp + 1 hours);
        vm.expectRevert(BlindEvaluator.WrongStatus.selector);
        evaluator.rejectUnsubmitted(jobId);
    }

    function test_constants() public view {
        assertEq(evaluator.SUBMIT_GRACE(), 600);
        assertEq(evaluator.NO_DELIVERABLE(), keccak256("blindpoc.no-deliverable"));
    }

    function test_rejectUnsubmitted_recordsReason() public {
        vm.startPrank(client);
        uint256 jobId = escrow.createJob(
            provider, address(evaluator), block.timestamp + 1 days, "", address(0)
        );
        escrow.setBudget(jobId, BUDGET, "");
        escrow.fund(jobId, BUDGET, "");
        vm.stopPrank();
        vm.warp(block.timestamp + 600);
        vm.expectEmit(address(escrow));
        emit IAgenticCommerce.JobRejected(
            jobId, address(evaluator), keccak256("blindpoc.no-deliverable")
        );
        evaluator.rejectUnsubmitted(jobId);
    }

    function test_rejectUnsubmitted_onlyJobsThatNameThisEvaluator() public {
        vm.startPrank(client);
        uint256 jobId =
            escrow.createJob(provider, makeAddr("other"), block.timestamp + 1 days, "", address(0));
        escrow.setBudget(jobId, BUDGET, "");
        escrow.fund(jobId, BUDGET, "");
        vm.stopPrank();
        vm.warp(block.timestamp + 1 hours);
        vm.expectRevert(BlindEvaluator.NotEvaluator.selector);
        evaluator.rejectUnsubmitted(jobId);
    }

    function testFuzz_vote_strangerRefused(address caller) public {
        vm.assume(caller != s1 && caller != s2 && caller != s3);
        uint256 jobId = _submittedJob(address(evaluator));
        vm.prank(caller);
        vm.expectRevert(BlindEvaluator.NotSigner.selector);
        evaluator.vote(jobId, true, VERDICT);
        vm.prank(caller);
        vm.expectRevert(BlindEvaluator.NotSigner.selector);
        evaluator.recordHandover(jobId, VERDICT);
    }

    // --- handover ---

    function test_recordHandover_onlyAfterPayment() public {
        uint256 jobId = _submittedJob(address(evaluator));
        vm.prank(s1);
        vm.expectRevert(BlindEvaluator.WrongStatus.selector);
        evaluator.recordHandover(jobId, keccak256("digest"));

        vm.prank(s1);
        evaluator.vote(jobId, true, VERDICT);
        vm.prank(s2);
        evaluator.vote(jobId, true, VERDICT);

        vm.prank(stranger);
        vm.expectRevert(BlindEvaluator.NotSigner.selector);
        evaluator.recordHandover(jobId, keccak256("digest"));

        vm.expectEmit(address(evaluator));
        emit BlindEvaluator.AccessHandedOver(jobId, s3, keccak256("digest"));
        vm.prank(s3);
        evaluator.recordHandover(jobId, keccak256("digest"));
    }

    function test_recordHandover_refusedForRejectedOrExpired() public {
        uint256 rejected = _submittedJob(address(evaluator));
        vm.prank(s1);
        evaluator.vote(rejected, false, VERDICT);
        vm.prank(s2);
        evaluator.vote(rejected, false, VERDICT);
        vm.prank(s1);
        vm.expectRevert(BlindEvaluator.WrongStatus.selector);
        evaluator.recordHandover(rejected, VERDICT);

        uint256 expired = _submittedJob(address(evaluator));
        vm.warp(block.timestamp + 1 days);
        escrow.claimRefund(expired);
        vm.prank(s1);
        vm.expectRevert(BlindEvaluator.WrongStatus.selector);
        evaluator.recordHandover(expired, VERDICT);

        uint256 foreign = _submittedJob(makeAddr("other"));
        vm.prank(s1);
        vm.expectRevert(BlindEvaluator.NotEvaluator.selector);
        evaluator.recordHandover(foreign, VERDICT);
    }

    // --- fuzz ---

    /// A provider is paid only when at least `threshold` signers voted pass with one hash.
    function testFuzz_paidOnlyWithMajority(bool v1, bool v2, bool v3, uint8 hashes) public {
        uint256 jobId = _submittedJob(address(evaluator));
        bool[3] memory passes = [v1, v2, v3];
        address[3] memory signers = [s1, s2, s3];
        uint256 passVotesSameHash;
        for (uint256 i = 0; i < 3; ++i) {
            if (_status(jobId) != IAgenticCommerce.JobStatus.Submitted) break;
            bytes32 h = (hashes >> i) & 1 == 1 ? keccak256("alt") : VERDICT;
            if (passes[i] && h == VERDICT) ++passVotesSameHash;
            vm.prank(signers[i]);
            evaluator.vote(jobId, passes[i], h);
        }
        if (usdc.balanceOf(provider) > 0) {
            IAgenticCommerce.JobStatus status = _status(jobId);
            assertEq(uint8(status), uint8(IAgenticCommerce.JobStatus.Completed));
            assertTrue(passVotesSameHash >= 2 || _countAlt(passes, hashes) >= 2);
        }
    }

    function _countAlt(bool[3] memory passes, uint8 hashes) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < 3; ++i) {
            if (passes[i] && (hashes >> i) & 1 == 1) ++n;
        }
    }
}
