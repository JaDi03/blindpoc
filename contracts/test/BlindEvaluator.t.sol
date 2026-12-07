// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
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
    address internal admin = makeAddr("admin");
    address internal stranger = makeAddr("stranger");

    uint256 internal s1Key;
    uint256 internal s2Key;
    uint256 internal s3Key;
    address internal s1;
    address internal s2;
    address internal s3;

    address internal p1 = makeAddr("payout1");
    address internal p2 = makeAddr("payout2");
    address internal p3 = makeAddr("payout3");

    uint256 internal constant DELAY = 10 minutes;
    uint256 internal constant BUDGET = 1_000_000;
    bytes32 internal constant POC = keccak256("poc");
    bytes32 internal constant VERDICT = keccak256("verdict");
    bytes32 internal constant ATTESTATION = keccak256("sui-attestation-digest");
    string internal constant JOB_DESC =
        "blindpoc pool 1 spec 0x0101010101010101010101010101010101010101010101010101010101010101";

    uint256 internal constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function setUp() public {
        vm.warp(1_800_000_000);
        s1Key = uint256(keccak256("blindpoc-test-signer-1"));
        s2Key = uint256(keccak256("blindpoc-test-signer-2"));
        s3Key = uint256(keccak256("blindpoc-test-signer-3"));
        s1 = vm.addr(s1Key);
        s2 = vm.addr(s2Key);
        s3 = vm.addr(s3Key);

        usdc = new MockUSDC();
        escrow = new AgenticEscrow(IERC20(address(usdc)));
        address[] memory signers = new address[](3);
        signers[0] = s1;
        signers[1] = s2;
        signers[2] = s3;
        address[] memory payouts = new address[](3);
        payouts[0] = p1;
        payouts[1] = p2;
        payouts[2] = p3;
        evaluator = new BlindEvaluator(escrow, signers, payouts, 2, admin, DELAY);

        usdc.mint(client, 100 * BUDGET);
        vm.prank(client);
        usdc.approve(address(escrow), type(uint256).max);
    }

    function _submittedJob(address jobEvaluator) internal returns (uint256 jobId) {
        vm.startPrank(client);
        jobId = escrow.createJob(
            provider, jobEvaluator, block.timestamp + 1 days, JOB_DESC, address(0)
        );
        escrow.setBudget(jobId, BUDGET, "");
        escrow.fund(jobId, BUDGET, "");
        vm.stopPrank();
        vm.prank(provider);
        escrow.submit(jobId, POC, "");
    }

    function _signers(uint256 n) internal pure returns (address[] memory list) {
        list = new address[](n);
        for (uint256 i = 0; i < n; ++i) {
            list[i] = address(uint160(0x1000 + i));
        }
    }

    function _payouts(uint256 n) internal pure returns (address[] memory list) {
        list = new address[](n);
        for (uint256 i = 0; i < n; ++i) {
            list[i] = address(uint160(0x2000 + i));
        }
    }

    function _status(uint256 jobId) internal view returns (IAgenticCommerce.JobStatus) {
        return escrow.getJob(jobId).status;
    }

    function _signDigest(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _verdictFor(uint256 jobId, bool pass, bytes32 verdictHash)
        internal
        pure
        returns (BlindEvaluator.SignedVerdict memory)
    {
        return BlindEvaluator.SignedVerdict({
            jobId: jobId,
            deliverable: POC,
            descriptionHash: keccak256(bytes(JOB_DESC)),
            pass: pass,
            verdictHash: verdictHash
        });
    }

    // --- constructor ---

    function _expectDeployRevert(
        IAgenticCommerce escrow_,
        address[] memory signers,
        address[] memory payouts,
        uint256 threshold,
        address admin_,
        uint256 delay_,
        bytes4 selector
    ) internal {
        try new BlindEvaluator(escrow_, signers, payouts, threshold, admin_, delay_) {
            fail();
        } catch (bytes memory err) {
            assertEq(bytes4(err), selector);
        }
    }

    function test_constructor_requiresStrictMajority() public {
        _expectDeployRevert(
            escrow,
            _signers(4),
            _payouts(4),
            2,
            admin,
            DELAY,
            BlindEvaluator.InvalidThreshold.selector
        );
        _expectDeployRevert(
            escrow,
            _signers(3),
            _payouts(3),
            0,
            admin,
            DELAY,
            BlindEvaluator.InvalidThreshold.selector
        );
        _expectDeployRevert(
            escrow,
            _signers(3),
            _payouts(3),
            4,
            admin,
            DELAY,
            BlindEvaluator.InvalidThreshold.selector
        );
        _expectDeployRevert(
            escrow,
            _signers(3),
            _payouts(3),
            1,
            admin,
            DELAY,
            BlindEvaluator.InvalidThreshold.selector
        );
        _expectDeployRevert(
            escrow,
            _signers(2),
            _payouts(2),
            1,
            admin,
            DELAY,
            BlindEvaluator.InvalidThreshold.selector
        );
        assertEq(
            new BlindEvaluator(escrow, _signers(4), _payouts(4), 3, admin, DELAY).threshold(), 3
        );
        assertEq(
            new BlindEvaluator(escrow, _signers(1), _payouts(1), 1, admin, DELAY).signerCount(), 1
        );
    }

    function test_constructor_rejectsBadSignerSetsAdminAndDelay() public {
        bytes4 invalid = BlindEvaluator.InvalidSignerSet.selector;
        _expectDeployRevert(escrow, new address[](0), new address[](0), 1, admin, DELAY, invalid);
        _expectDeployRevert(escrow, _signers(17), _payouts(17), 9, admin, DELAY, invalid);
        _expectDeployRevert(escrow, _signers(2), _payouts(1), 2, admin, DELAY, invalid);

        address[] memory dup = new address[](2);
        dup[0] = s1;
        dup[1] = s1;
        _expectDeployRevert(escrow, dup, _payouts(2), 2, admin, DELAY, invalid);
        _expectDeployRevert(escrow, new address[](1), _payouts(1), 1, admin, DELAY, invalid);
        _expectDeployRevert(escrow, _signers(1), new address[](1), 1, admin, DELAY, invalid);
        _expectDeployRevert(
            IAgenticCommerce(address(0)),
            _signers(1),
            _payouts(1),
            1,
            admin,
            DELAY,
            BlindEvaluator.ZeroAddress.selector
        );
        _expectDeployRevert(
            escrow,
            _signers(1),
            _payouts(1),
            1,
            address(0),
            DELAY,
            BlindEvaluator.ZeroAddress.selector
        );
        _expectDeployRevert(
            escrow,
            _signers(1),
            _payouts(1),
            1,
            admin,
            DELAY - 1,
            BlindEvaluator.InvalidDelay.selector
        );
        _expectDeployRevert(
            escrow,
            _signers(1),
            _payouts(1),
            1,
            admin,
            7 days + 1,
            BlindEvaluator.InvalidDelay.selector
        );
        assertEq(
            new BlindEvaluator(escrow, _signers(16), _payouts(16), 9, admin, 7 days).signerCount(),
            16
        );
    }

    // --- EIP-712 vector ---

    function test_eip712_matchesSharedInterfaceVector() public {
        address target = 0x000000000000000000000000000000000000bEEF;
        vm.chainId(5042002);
        deployCodeTo(
            "BlindEvaluator.sol:BlindEvaluator",
            abi.encode(escrow, _signers(1), _payouts(1), uint256(1), admin, DELAY),
            target
        );
        BlindEvaluator vecEval = BlindEvaluator(target);

        BlindEvaluator.SignedVerdict memory v = BlindEvaluator.SignedVerdict({
            jobId: 7,
            deliverable: bytes32(
                bytes32(uint256(0x1111111111111111111111111111111111111111111111111111111111111111))
            ),
            descriptionHash: bytes32(
                uint256(0x2222222222222222222222222222222222222222222222222222222222222222)
            ),
            pass: true,
            verdictHash: bytes32(
                uint256(0x3333333333333333333333333333333333333333333333333333333333333333)
            )
        });

        assertEq(
            vecEval.VERDICT_TYPEHASH(),
            0x59fdadb6d19230785b44660fb3bc093be50da27e23c33b97a0e4989b9dcefe65
        );
        assertEq(
            vecEval.domainSeparator(),
            0xbdd8ab6814471130391e2276262123c6a1a26a3d6b4beaa863f504d3d4fd120e
        );
        assertEq(
            vecEval.verdictStructHash(v),
            0x6fed32dcc996ab2f630180078bc31067caa34353c97bddd26ad6854dad0f9ace
        );
        assertEq(
            vecEval.verdictDigest(v),
            0x10e93104eb2767e38c65a820fa9b4c03cb7e9b14b94d4b86c78aa13a228f2d54
        );

        vm.chainId(1);
        assertTrue(
            vecEval.domainSeparator()
                != 0xbdd8ab6814471130391e2276262123c6a1a26a3d6b4beaa863f504d3d4fd120e
        );
    }

    // --- direct voting ---

    function test_vote_majorityPassPaysProvider() public {
        uint256 jobId = _submittedJob(address(evaluator));
        vm.prank(s1);
        evaluator.vote(jobId, true, VERDICT);
        assertEq(usdc.balanceOf(provider), 0, "one vote must not pay");
        assertEq(evaluator.majorityPayouts(jobId).length, 0);

        vm.expectEmit(address(evaluator));
        emit BlindEvaluator.Verdict(jobId, true, VERDICT);
        vm.prank(s2);
        evaluator.vote(jobId, true, VERDICT);

        assertEq(usdc.balanceOf(provider), BUDGET);
        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Completed));
        address[] memory payouts = evaluator.majorityPayouts(jobId);
        assertEq(payouts.length, 2);
        assertEq(payouts[0], p1);
        assertEq(payouts[1], p2);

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
        address[] memory payouts = evaluator.majorityPayouts(jobId);
        assertEq(payouts.length, 2);
        assertEq(payouts[0], p1);
        assertEq(payouts[1], p3);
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
        address[] memory payouts = evaluator.majorityPayouts(jobId);
        assertEq(payouts.length, 2);
        assertEq(payouts[0], p2);
        assertEq(payouts[1], p3);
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
        assertEq(evaluator.majorityPayouts(jobId).length, 0);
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

    // --- signed voting (EIP-712) ---

    function test_voteBySig_relayedByStrangerMixesWithDirectVote() public {
        uint256 jobId = _submittedJob(address(evaluator));
        BlindEvaluator.SignedVerdict memory v = _verdictFor(jobId, true, VERDICT);
        bytes memory sig1 = _signDigest(s1Key, evaluator.verdictDigest(v));

        vm.prank(stranger);
        evaluator.voteBySig(v, sig1);
        assertEq(usdc.balanceOf(provider), 0);

        vm.prank(s2);
        evaluator.vote(jobId, true, VERDICT);
        assertEq(usdc.balanceOf(provider), BUDGET);
        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Completed));
    }

    function test_voteBySig_refusesReplayCrossJobContractAndChain() public {
        uint256 job1 = _submittedJob(address(evaluator));
        uint256 job2 = _submittedJob(address(evaluator));

        BlindEvaluator.SignedVerdict memory v1 = _verdictFor(job1, true, VERDICT);
        bytes memory sig1 = _signDigest(s1Key, evaluator.verdictDigest(v1));

        // relay on job1 succeeds once, replay reverts AlreadyVoted
        vm.prank(stranger);
        evaluator.voteBySig(v1, sig1);
        vm.prank(stranger);
        vm.expectRevert(BlindEvaluator.AlreadyVoted.selector);
        evaluator.voteBySig(v1, sig1);

        // same signature cannot vote on another job (jobId mismatch in digest -> recovers wrong signer)
        BlindEvaluator.SignedVerdict memory v2 = _verdictFor(job2, true, VERDICT);
        vm.prank(stranger);
        vm.expectRevert(BlindEvaluator.NotSigner.selector);
        evaluator.voteBySig(v2, sig1);

        // same signature rejected on another BlindEvaluator contract (verifyingContract mismatch)
        address[] memory signers = new address[](1);
        signers[0] = s1;
        address[] memory payouts = new address[](1);
        payouts[0] = p1;
        BlindEvaluator otherEval = new BlindEvaluator(escrow, signers, payouts, 1, admin, DELAY);
        uint256 jobOther = _submittedJob(address(otherEval));
        BlindEvaluator.SignedVerdict memory vOther = _verdictFor(jobOther, true, VERDICT);
        bytes memory sigForJobOtherOnFirst = _signDigest(s1Key, evaluator.verdictDigest(vOther));
        vm.expectRevert(BlindEvaluator.NotSigner.selector);
        otherEval.voteBySig(vOther, sigForJobOtherOnFirst);

        // cross-chain signature fails
        bytes memory sigChainMain = _signDigest(s2Key, evaluator.verdictDigest(v2));
        uint256 prevChain = block.chainid;
        vm.chainId(prevChain + 1);
        vm.expectRevert(BlindEvaluator.NotSigner.selector);
        evaluator.voteBySig(v2, sigChainMain);
        vm.chainId(prevChain);
    }

    function test_voteBySig_refusesMalleableAndBadFields() public {
        uint256 jobId = _submittedJob(address(evaluator));
        BlindEvaluator.SignedVerdict memory v = _verdictFor(jobId, true, VERDICT);

        // high-s malleable signature rejected
        (uint8 vByte, bytes32 r, bytes32 s) = vm.sign(s2Key, evaluator.verdictDigest(v));
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        uint8 flippedV = vByte == 27 ? 28 : 27;
        bytes memory malleable = abi.encodePacked(r, highS, flippedV);
        vm.expectRevert(abi.encodeWithSelector(ECDSA.ECDSAInvalidSignatureS.selector, highS));
        evaluator.voteBySig(v, malleable);

        // invalid length rejected
        vm.expectRevert(abi.encodeWithSelector(ECDSA.ECDSAInvalidSignatureLength.selector, 64));
        evaluator.voteBySig(v, new bytes(64));

        // wrong deliverable rejected
        BlindEvaluator.SignedVerdict memory badDeliv = BlindEvaluator.SignedVerdict({
            jobId: jobId,
            deliverable: keccak256("other-poc"),
            descriptionHash: keccak256(bytes(JOB_DESC)),
            pass: true,
            verdictHash: VERDICT
        });
        bytes memory sigBadDeliv = _signDigest(s2Key, evaluator.verdictDigest(badDeliv));
        vm.expectRevert(BlindEvaluator.DeliverableMismatch.selector);
        evaluator.voteBySig(badDeliv, sigBadDeliv);

        // wrong descriptionHash rejected
        BlindEvaluator.SignedVerdict memory badDesc = BlindEvaluator.SignedVerdict({
            jobId: jobId,
            deliverable: POC,
            descriptionHash: keccak256("other-spec"),
            pass: true,
            verdictHash: VERDICT
        });
        bytes memory sigBadDesc = _signDigest(s2Key, evaluator.verdictDigest(badDesc));
        vm.expectRevert(BlindEvaluator.DescriptionHashMismatch.selector);
        evaluator.voteBySig(badDesc, sigBadDesc);

        // empty verdictHash rejected
        BlindEvaluator.SignedVerdict memory emptyV = _verdictFor(jobId, true, bytes32(0));
        bytes memory sigEmptyV = _signDigest(s2Key, evaluator.verdictDigest(emptyV));
        vm.expectRevert(BlindEvaluator.EmptyVerdict.selector);
        evaluator.voteBySig(emptyV, sigEmptyV);
    }

    function testFuzz_voteBySig_nonSignerRefused(uint256 rawKey) public {
        uint256 key = bound(rawKey, 1, SECP256K1_N - 1);
        address signer = vm.addr(key);
        vm.assume(signer != s1 && signer != s2 && signer != s3);

        uint256 jobId = _submittedJob(address(evaluator));
        BlindEvaluator.SignedVerdict memory v = _verdictFor(jobId, true, VERDICT);
        bytes memory sig = _signDigest(key, evaluator.verdictDigest(v));

        vm.expectRevert(BlindEvaluator.NotSigner.selector);
        evaluator.voteBySig(v, sig);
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
        assertEq(evaluator.MIN_ROTATION_DELAY(), 600);
        assertEq(evaluator.MAX_ROTATION_DELAY(), 7 days);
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

    // --- handover (direct and signed) ---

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

        vm.prank(s3);
        vm.expectRevert(BlindEvaluator.EmptyDigest.selector);
        evaluator.recordHandover(jobId, bytes32(0));

        vm.expectEmit(address(evaluator));
        emit BlindEvaluator.AccessHandedOver(jobId, s3, keccak256("digest"));
        vm.prank(s3);
        evaluator.recordHandover(jobId, keccak256("digest"));

        vm.prank(s3);
        vm.expectRevert(BlindEvaluator.AlreadyRecorded.selector);
        evaluator.recordHandover(jobId, keccak256("digest"));
    }

    function test_recordHandoverBySig_relayedAndAntiReplay() public {
        uint256 jobId = _submittedJob(address(evaluator));
        bytes32 suiDigest = keccak256("sui-handover-digest");
        BlindEvaluator.SignedHandover memory h =
            BlindEvaluator.SignedHandover({jobId: jobId, suiDigest: suiDigest});
        bytes memory sig = _signDigest(s3Key, evaluator.handoverDigest(h));

        vm.expectRevert(BlindEvaluator.WrongStatus.selector);
        evaluator.recordHandoverBySig(h, sig);

        vm.prank(s1);
        evaluator.vote(jobId, true, VERDICT);
        vm.prank(s2);
        evaluator.vote(jobId, true, VERDICT);

        vm.expectEmit(address(evaluator));
        emit BlindEvaluator.AccessHandedOver(jobId, s3, suiDigest);
        vm.prank(stranger);
        evaluator.recordHandoverBySig(h, sig);

        vm.expectRevert(BlindEvaluator.AlreadyRecorded.selector);
        evaluator.recordHandoverBySig(h, sig);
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

    // --- signer rotation ---

    function test_rotation_proposeWaitApplyAndCancel() public {
        uint256 newKey = uint256(keccak256("rotated-signer"));
        address newSigner = vm.addr(newKey);
        address newPayout = makeAddr("newPayout");

        vm.prank(stranger);
        vm.expectRevert(BlindEvaluator.NotAdmin.selector);
        evaluator.proposeRotation(s1, newSigner, newPayout, ATTESTATION);

        vm.prank(admin);
        vm.expectRevert(BlindEvaluator.EmptyAttestation.selector);
        evaluator.proposeRotation(s1, newSigner, newPayout, bytes32(0));

        vm.prank(admin);
        vm.expectRevert(BlindEvaluator.AlreadySigner.selector);
        evaluator.proposeRotation(s1, s2, newPayout, ATTESTATION);

        vm.prank(admin);
        vm.expectRevert(BlindEvaluator.InvalidRotation.selector);
        evaluator.proposeRotation(s1, s1, p1, ATTESTATION);

        vm.expectRevert(BlindEvaluator.NoPendingRotation.selector);
        evaluator.applyRotation();

        vm.prank(admin);
        vm.expectEmit(address(evaluator));
        emit BlindEvaluator.RotationProposed(
            1, s1, newSigner, newPayout, ATTESTATION, block.timestamp + DELAY
        );
        evaluator.proposeRotation(s1, newSigner, newPayout, ATTESTATION);

        vm.prank(admin);
        vm.expectRevert(BlindEvaluator.RotationPending.selector);
        evaluator.proposeRotation(s2, newSigner, newPayout, ATTESTATION);

        vm.prank(stranger);
        vm.expectRevert(BlindEvaluator.NotAdmin.selector);
        evaluator.cancelRotation();

        vm.prank(admin);
        vm.expectEmit(address(evaluator));
        emit BlindEvaluator.RotationCancelled(1, s1, newSigner);
        evaluator.cancelRotation();

        vm.prank(admin);
        evaluator.proposeRotation(s1, newSigner, newPayout, ATTESTATION);

        vm.warp(block.timestamp + DELAY - 1);
        vm.expectRevert(BlindEvaluator.RotationNotReady.selector);
        evaluator.applyRotation();

        vm.warp(block.timestamp + 1);
        vm.prank(stranger);
        vm.expectEmit(address(evaluator));
        emit BlindEvaluator.RotationApplied(1, s1, newSigner, newPayout, ATTESTATION);
        evaluator.applyRotation();

        assertFalse(evaluator.isSigner(s1));
        assertTrue(evaluator.isSigner(newSigner));
        assertEq(evaluator.slotSigner(1), newSigner);
        assertEq(evaluator.slotPayout(1), newPayout);
        assertEq(evaluator.payoutOf(newSigner), newPayout);
        assertEq(evaluator.payoutOf(s1), address(0));
        assertEq(evaluator.signerCount(), 3);
        assertEq(evaluator.threshold(), 2);

        // payout-only rotation preserves signer
        address secondPayout = makeAddr("secondPayout");
        vm.prank(admin);
        evaluator.proposeRotation(newSigner, newSigner, secondPayout, ATTESTATION);
        vm.warp(block.timestamp + DELAY);
        evaluator.applyRotation();
        assertTrue(evaluator.isSigner(newSigner));
        assertEq(evaluator.payoutOf(newSigner), secondPayout);
    }

    function test_rotation_midJobBlocksDoubleVoteAndPreservesVoteTimePayout() public {
        uint256 jobId = _submittedJob(address(evaluator));
        uint256 r1Key = uint256(keccak256("replacement-slot1"));
        address r1 = vm.addr(r1Key);
        address r1Payout = makeAddr("r1Payout");

        // slot 1 votes before rotation; payout p1 is captured at vote time
        vm.prank(s1);
        evaluator.vote(jobId, true, VERDICT);

        vm.prank(admin);
        evaluator.proposeRotation(s1, r1, r1Payout, ATTESTATION);
        vm.warp(block.timestamp + DELAY);
        evaluator.applyRotation();

        // replacement in slot 1 cannot vote again on the same job
        vm.prank(r1);
        vm.expectRevert(BlindEvaluator.AlreadyVoted.selector);
        evaluator.vote(jobId, false, keccak256("evil"));

        // old s1 re-enters slot 2 and still cannot vote twice on the same job
        vm.prank(admin);
        evaluator.proposeRotation(s2, s1, makeAddr("s1NewPayout"), ATTESTATION);
        vm.warp(block.timestamp + DELAY);
        evaluator.applyRotation();

        vm.prank(s1);
        vm.expectRevert(BlindEvaluator.AlreadyVoted.selector);
        evaluator.vote(jobId, true, VERDICT);

        // unvoted slot 3 rotates and settles the job
        uint256 r3Key = uint256(keccak256("replacement-slot3"));
        address r3 = vm.addr(r3Key);
        address r3Payout = makeAddr("r3Payout");
        vm.prank(admin);
        evaluator.proposeRotation(s3, r3, r3Payout, ATTESTATION);
        vm.warp(block.timestamp + DELAY);
        evaluator.applyRotation();

        BlindEvaluator.SignedVerdict memory v = _verdictFor(jobId, true, VERDICT);
        bytes memory sig3 = _signDigest(r3Key, evaluator.verdictDigest(v));
        vm.prank(stranger);
        evaluator.voteBySig(v, sig3);

        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Completed));
        address[] memory payouts = evaluator.majorityPayouts(jobId);
        assertEq(payouts.length, 2);
        assertEq(payouts[0], p1);
        assertEq(payouts[1], r3Payout);
    }

    function test_rotation_deployStartEnclaveProposeWaitApplyVoteBySig() public {
        address bootstrap = makeAddr("bootstrap");
        address payout = makeAddr("operatorPayout");
        address[] memory signers = new address[](1);
        signers[0] = bootstrap;
        address[] memory payouts = new address[](1);
        payouts[0] = payout;

        BlindEvaluator singleEval = new BlindEvaluator(escrow, signers, payouts, 1, admin, DELAY);
        uint256 jobId = _submittedJob(address(singleEval));

        // enclave boots after deployment and generates ephemeral key
        uint256 enclaveKey = uint256(keccak256("ephemeral-enclave-boot-1"));
        address enclaveAddr = vm.addr(enclaveKey);

        vm.prank(admin);
        singleEval.proposeRotation(bootstrap, enclaveAddr, payout, ATTESTATION);
        vm.warp(block.timestamp + DELAY);
        singleEval.applyRotation();

        BlindEvaluator.SignedVerdict memory v = _verdictFor(jobId, true, VERDICT);
        bytes memory sig = _signDigest(enclaveKey, singleEval.verdictDigest(v));
        vm.prank(stranger);
        singleEval.voteBySig(v, sig);

        assertEq(uint8(_status(jobId)), uint8(IAgenticCommerce.JobStatus.Completed));
        assertEq(singleEval.majorityPayouts(jobId)[0], payout);
    }

    function testFuzz_rotation_strangerCannotProposeOrCancel(address caller) public {
        vm.assume(caller != admin);
        vm.prank(caller);
        vm.expectRevert(BlindEvaluator.NotAdmin.selector);
        evaluator.proposeRotation(s1, makeAddr("x"), p1, ATTESTATION);

        vm.prank(admin);
        evaluator.proposeRotation(s1, makeAddr("x"), p1, ATTESTATION);
        vm.prank(caller);
        vm.expectRevert(BlindEvaluator.NotAdmin.selector);
        evaluator.cancelRotation();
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
