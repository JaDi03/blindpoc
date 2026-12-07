// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {AgenticEscrow} from "../src/AgenticEscrow.sol";
import {BlindEvaluator} from "../src/BlindEvaluator.sol";
import {BountyPool} from "../src/BountyPool.sol";

/// @notice Deploys the escrow, the evaluator and the bounty pool for one network.
/// @dev Network values come from config/<NETWORK>.json; signers from EVALUATOR_SIGNERS and the
/// deployer key from DEPLOYER_PRIVATE_KEY, so no key ever appears on the command line.
contract Deploy is Script {
    error WrongChain(uint256 expected, uint256 actual);
    error WiringMismatch();

    function run()
        external
        returns (AgenticEscrow escrow, BlindEvaluator evaluator, BountyPool pool)
    {
        string memory json = vm.readFile(
            string.concat(vm.projectRoot(), "/config/", vm.envString("NETWORK"), ".json")
        );
        uint256 chainId = vm.parseJsonUint(json, ".chainId");
        if (block.chainid != chainId) revert WrongChain(chainId, block.chainid);
        address token = vm.parseJsonAddress(json, ".paymentToken");
        uint256 threshold = vm.parseJsonUint(json, ".evaluatorThreshold");
        address[] memory signers = vm.envAddress("EVALUATOR_SIGNERS", ",");

        uint256 key = vm.envOr("DEPLOYER_PRIVATE_KEY", uint256(0));
        if (key == 0) vm.startBroadcast();
        else vm.startBroadcast(key);
        escrow = new AgenticEscrow(IERC20(token));
        evaluator = new BlindEvaluator(escrow, signers, threshold);
        pool = new BountyPool(escrow, address(evaluator));
        vm.stopBroadcast();

        // the pool, the evaluator and the escrow must all point at each other and at the token
        if (
            address(escrow.paymentToken()) != token
                || address(evaluator.escrow()) != address(escrow)
                || pool.evaluator() != address(evaluator)
                || address(pool.escrow()) != address(escrow) || address(pool.token()) != token
                || evaluator.threshold() != threshold || evaluator.signerCount() != signers.length
        ) revert WiringMismatch();
    }
}
