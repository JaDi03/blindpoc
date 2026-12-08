// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {AgenticEscrow} from "../src/AgenticEscrow.sol";
import {BlindEvaluator} from "../src/BlindEvaluator.sol";
import {BountyPool} from "../src/BountyPool.sol";
import {IAgenticCommerce} from "../src/interfaces/IAgenticCommerce.sol";
import {MockUSDC} from "./mocks/MockUSDC.sol";

contract DeployTest is Test {
    address internal constant USDC = 0x3600000000000000000000000000000000000000;

    address internal admin = makeAddr("admin");
    address internal signer = makeAddr("signer");
    address internal payout = makeAddr("payout");

    function setUp() public {
        vm.warp(1_800_000_000);
        vm.setEnv("NETWORK", "arc-testnet");
        vm.setEnv("DEPLOYER_PRIVATE_KEY", "0");
        vm.setEnv("ESCROW_ADDRESS", "0x0000000000000000000000000000000000000000");
        vm.setEnv("EVALUATOR_ADMIN", vm.toString(admin));
        vm.setEnv("EVALUATOR_SIGNERS", vm.toString(signer));
        vm.setEnv("EVALUATOR_PAYOUTS", vm.toString(payout));
    }

    function test_deploy_wiresContractsForArcTestnet() public {
        vm.chainId(5042002);
        (AgenticEscrow escrow, BlindEvaluator evaluator, BountyPool pool) = new Deploy().run();
        assertEq(address(escrow.paymentToken()), USDC);
        assertEq(address(evaluator.escrow()), address(escrow));
        assertEq(evaluator.threshold(), 1);
        assertEq(evaluator.admin(), admin);
        assertEq(evaluator.rotationDelay(), 600);
        assertTrue(evaluator.isSigner(signer));
        assertEq(evaluator.payoutOf(signer), payout);
        assertEq(address(pool.evaluator()), address(evaluator));
        assertEq(address(pool.escrow()), address(escrow));
        assertEq(address(pool.token()), USDC);
    }

    function test_deploy_reusesExistingEscrow() public {
        vm.chainId(5042002);
        AgenticEscrow existing = new AgenticEscrow(IERC20(USDC));
        address[] memory signers = new address[](1);
        signers[0] = signer;
        address[] memory payouts = new address[](1);
        payouts[0] = payout;

        (AgenticEscrow escrow, BlindEvaluator evaluator, BountyPool pool) =
            new Deploy().deploy(5042002, USDC, 1, 600, admin, signers, payouts, address(existing));
        assertEq(address(escrow), address(existing));
        assertEq(address(evaluator.escrow()), address(existing));
        assertEq(address(pool.escrow()), address(existing));
    }

    function test_deploy_refusesEscrowWithWrongToken() public {
        vm.chainId(5042002);
        MockUSDC otherToken = new MockUSDC();
        AgenticEscrow wrongEscrow = new AgenticEscrow(IERC20(address(otherToken)));
        address[] memory signers = new address[](1);
        signers[0] = signer;
        address[] memory payouts = new address[](1);
        payouts[0] = payout;

        Deploy script = new Deploy();
        vm.expectRevert(Deploy.WiringMismatch.selector);
        script.deploy(5042002, USDC, 1, 600, admin, signers, payouts, address(wrongEscrow));
    }

    function test_deploy_refusesOtherChains() public {
        vm.chainId(1);
        Deploy script = new Deploy();
        vm.expectRevert(abi.encodeWithSelector(Deploy.WrongChain.selector, 5042002, 1));
        script.run();
    }

    function test_deploy_postDeployEnclaveRotationAndFeeClaimE2E() public {
        vm.chainId(5042002);
        MockUSDC mock = new MockUSDC();
        vm.etch(USDC, address(mock).code);

        (, BlindEvaluator evaluator, BountyPool pool) = new Deploy().run();

        uint256 enclaveKey = uint256(keccak256("post-deploy-enclave-key"));
        address enclaveSigner = vm.addr(enclaveKey);
        bytes32 attestation = keccak256("sui-enclave-object-digest");

        vm.prank(admin);
        evaluator.proposeRotation(signer, enclaveSigner, payout, attestation);
        vm.warp(block.timestamp + evaluator.rotationDelay());
        evaluator.applyRotation();

        assertFalse(evaluator.isSigner(signer));
        assertTrue(evaluator.isSigner(enclaveSigner));
        assertEq(evaluator.payoutOf(enclaveSigner), payout);

        address owner = makeAddr("poolOwner");
        address whitehat = makeAddr("whitehat");
        uint256 reward = 1_000_000;
        uint256 bond = 100_000;
        uint256 fee = 50_000;
        MockUSDC(USDC).mint(owner, reward + fee);
        MockUSDC(USDC).mint(whitehat, bond);

        vm.startPrank(owner);
        IERC20(USDC).approve(address(pool), type(uint256).max);
        uint256 poolId = pool.createPool(
            keccak256("spec"), "", reward, 1, block.timestamp + 7 days, 1 hours, bond, fee, fee
        );
        vm.stopPrank();

        bytes32 poc = keccak256("real-poc");
        vm.startPrank(whitehat);
        IERC20(USDC).approve(address(pool), type(uint256).max);
        uint256 jobId = pool.open(poolId);
        pool.escrow().submit(jobId, poc, "");
        vm.stopPrank();

        _relayPassVerdict(evaluator, pool, enclaveKey, jobId, poc);
        assertEq(MockUSDC(USDC).balanceOf(whitehat), reward);

        pool.release(jobId);
        vm.prank(whitehat);
        pool.claim();
        assertEq(MockUSDC(USDC).balanceOf(whitehat), reward + bond);

        vm.prank(payout);
        pool.claim();
        assertEq(MockUSDC(USDC).balanceOf(payout), fee);
    }

    function _relayPassVerdict(
        BlindEvaluator evaluator,
        BountyPool pool,
        uint256 enclaveKey,
        uint256 jobId,
        bytes32 poc
    ) internal {
        IAgenticCommerce.Job memory job = pool.escrow().getJob(jobId);
        BlindEvaluator.SignedVerdict memory v = BlindEvaluator.SignedVerdict({
            jobId: jobId,
            deliverable: poc,
            descriptionHash: keccak256(bytes(job.description)),
            pass: true,
            verdictHash: keccak256("public-verdict-json")
        });
        (uint8 vByte, bytes32 r, bytes32 s) = vm.sign(enclaveKey, evaluator.verdictDigest(v));
        bytes memory sig = abi.encodePacked(r, s, vByte);
        vm.prank(makeAddr("relayer"));
        evaluator.voteBySig(v, sig);
    }
}
