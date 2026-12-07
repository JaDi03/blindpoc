// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {AgenticEscrow} from "../src/AgenticEscrow.sol";
import {BlindEvaluator} from "../src/BlindEvaluator.sol";
import {BountyPool} from "../src/BountyPool.sol";

contract DeployTest is Test {
    address internal constant USDC = 0x3600000000000000000000000000000000000000;

    function setUp() public {
        vm.setEnv("NETWORK", "arc-testnet");
        vm.setEnv("DEPLOYER_PRIVATE_KEY", "0");
        vm.setEnv("EVALUATOR_SIGNERS", vm.toString(makeAddr("signer")));
    }

    function test_deploy_wiresContractsForArcTestnet() public {
        vm.chainId(5042002);
        (AgenticEscrow escrow, BlindEvaluator evaluator, BountyPool pool) = new Deploy().run();
        assertEq(address(escrow.paymentToken()), USDC);
        assertEq(address(evaluator.escrow()), address(escrow));
        assertEq(evaluator.threshold(), 1);
        assertTrue(evaluator.isSigner(makeAddr("signer")));
        assertEq(pool.evaluator(), address(evaluator));
        assertEq(address(pool.escrow()), address(escrow));
        assertEq(address(pool.token()), USDC);
    }

    function test_deploy_refusesOtherChains() public {
        vm.chainId(1);
        Deploy script = new Deploy();
        vm.expectRevert(abi.encodeWithSelector(Deploy.WrongChain.selector, 5042002, 1));
        script.run();
    }
}
