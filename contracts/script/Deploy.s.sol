// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {AgenticEscrow} from "../src/AgenticEscrow.sol";
import {BlindEvaluator} from "../src/BlindEvaluator.sol";
import {BountyPool} from "../src/BountyPool.sol";

/// @notice Deploys (or reuses) the escrow and deploys the v2 evaluator and bounty pool.
/// @dev Network values come from config/<NETWORK>.json; admin, signers, payouts and optional
/// ESCROW_ADDRESS come from env; deployer key comes from DEPLOYER_PRIVATE_KEY.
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
        address token = vm.parseJsonAddress(json, ".paymentToken");
        uint256 threshold = vm.parseJsonUint(json, ".evaluatorThreshold");
        uint256 rotationDelay = vm.parseJsonUint(json, ".rotationDelay");
        address admin = vm.envAddress("EVALUATOR_ADMIN");
        address[] memory signers = vm.envAddress("EVALUATOR_SIGNERS", ",");
        address[] memory payouts = vm.envAddress("EVALUATOR_PAYOUTS", ",");
        address existingEscrow = vm.envOr("ESCROW_ADDRESS", address(0));

        return
            deploy(
                chainId, token, threshold, rotationDelay, admin, signers, payouts, existingEscrow
            );
    }

    /// @notice Deploys and verifies wiring for the given network parameters.
    function deploy(
        uint256 chainId,
        address token,
        uint256 threshold,
        uint256 rotationDelay,
        address admin,
        address[] memory signers,
        address[] memory payouts,
        address existingEscrow
    ) public returns (AgenticEscrow escrow, BlindEvaluator evaluator, BountyPool pool) {
        if (block.chainid != chainId) revert WrongChain(chainId, block.chainid);

        uint256 key = vm.envOr("DEPLOYER_PRIVATE_KEY", uint256(0));
        if (key == 0) vm.startBroadcast();
        else vm.startBroadcast(key);

        escrow = existingEscrow == address(0)
            ? new AgenticEscrow(IERC20(token))
            : AgenticEscrow(existingEscrow);
        evaluator = new BlindEvaluator(escrow, signers, payouts, threshold, admin, rotationDelay);
        pool = new BountyPool(escrow, evaluator);
        vm.stopBroadcast();

        // the pool, the evaluator and the escrow must all point at each other and at the token
        if (
            address(escrow.paymentToken()) != token
                || address(evaluator.escrow()) != address(escrow)
                || address(pool.evaluator()) != address(evaluator)
                || address(pool.escrow()) != address(escrow) || address(pool.token()) != token
                || evaluator.threshold() != threshold || evaluator.signerCount() != signers.length
                || evaluator.admin() != admin || evaluator.rotationDelay() != rotationDelay
        ) revert WiringMismatch();

        for (uint256 i = 0; i < signers.length; ++i) {
            if (!evaluator.isSigner(signers[i]) || evaluator.payoutOf(signers[i]) != payouts[i]) {
                revert WiringMismatch();
            }
        }
    }
}
