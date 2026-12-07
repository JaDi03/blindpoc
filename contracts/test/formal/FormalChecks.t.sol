// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {AgenticEscrow} from "../../src/AgenticEscrow.sol";
import {BlindEvaluator} from "../../src/BlindEvaluator.sol";
import {BountyPool} from "../../src/BountyPool.sol";
import {IAgenticCommerce} from "../../src/interfaces/IAgenticCommerce.sol";
import {MockUSDC} from "../mocks/MockUSDC.sol";

/// @notice Symbolic checks run with Halmos: each `check_` must hold for every input.
contract FormalChecks is Test {
    AgenticEscrow internal escrow;
    MockUSDC internal usdc;

    address internal constant CLIENT = address(0xC11E);
    address internal constant PROVIDER = address(0xB0B);
    address internal constant EVALUATOR = address(0xE7A1);
    address internal constant ADMIN = address(0xAD01);

    function setUp() public {
        usdc = new MockUSDC();
        escrow = new AgenticEscrow(IERC20(address(usdc)));
    }

    function _submitted(uint256 budget) internal returns (uint256 jobId) {
        usdc.mint(CLIENT, budget);
        vm.startPrank(CLIENT);
        usdc.approve(address(escrow), budget);
        jobId = escrow.createJob(PROVIDER, EVALUATOR, block.timestamp + 1 days, "", address(0));
        escrow.setBudget(jobId, budget, "");
        escrow.fund(jobId, budget, "");
        vm.stopPrank();
        vm.prank(PROVIDER);
        escrow.submit(jobId, bytes32(uint256(1)), "");
    }

    /// The provider receives exactly the funded budget, and the escrow keeps nothing.
    function check_completePaysExactBudget(uint256 budget) public {
        vm.assume(budget > 0 && budget < type(uint128).max);
        uint256 jobId = _submitted(budget);
        vm.prank(EVALUATOR);
        escrow.complete(jobId, bytes32(0), "");
        assertEq(usdc.balanceOf(PROVIDER), budget);
        assertEq(usdc.balanceOf(address(escrow)), 0);
    }

    /// Nobody but the job's evaluator can release the payment.
    function check_onlyEvaluatorCompletes(address caller, uint256 budget) public {
        vm.assume(caller != EVALUATOR);
        vm.assume(budget > 0 && budget < type(uint128).max);
        uint256 jobId = _submitted(budget);
        vm.prank(caller);
        try escrow.complete(jobId, bytes32(0), "") {
            assertTrue(false);
        } catch {}
        assertEq(usdc.balanceOf(PROVIDER), 0);
    }

    /// The client cannot be charged an amount other than the one it confirms.
    function check_fundChargesOnlyExpectedBudget(uint256 budget, uint256 expected) public {
        vm.assume(budget > 0 && budget < type(uint128).max);
        vm.assume(expected < type(uint128).max);
        usdc.mint(CLIENT, type(uint128).max);
        vm.startPrank(CLIENT);
        usdc.approve(address(escrow), type(uint256).max);
        uint256 jobId =
            escrow.createJob(PROVIDER, EVALUATOR, block.timestamp + 1 days, "", address(0));
        vm.stopPrank();
        vm.prank(PROVIDER);
        escrow.setBudget(jobId, budget, "");
        vm.prank(CLIENT);
        try escrow.fund(jobId, expected, "") {
            assertEq(budget, expected);
            assertEq(usdc.balanceOf(address(escrow)), expected);
        } catch {
            assertEq(usdc.balanceOf(address(escrow)), 0);
        }
    }

    /// With a strict majority threshold, two different verdicts can never both reach it.
    function check_noTwoMajorities(uint8 n, uint8 k, uint8 a, uint8 b) public pure {
        vm.assume(n > 0 && n <= 16);
        vm.assume(k > 0 && k <= n && uint256(k) * 2 > n);
        vm.assume(uint256(a) + b <= n);
        assertFalse(a >= k && b >= k);
    }

    /// On the real contract, a provider is paid only when two of three signers vote pass with
    /// the same verdict hash, whatever the order and content of the votes.
    function check_votePaysOnlyOnMajority(
        bool p1,
        bool p2,
        bool p3,
        bytes32 h1,
        bytes32 h2,
        bytes32 h3
    ) public {
        vm.assume(h1 != bytes32(0) && h2 != bytes32(0) && h3 != bytes32(0));
        address[] memory signers = new address[](3);
        signers[0] = address(0x5101);
        signers[1] = address(0x5102);
        signers[2] = address(0x5103);
        address[] memory payouts = new address[](3);
        payouts[0] = address(0x6101);
        payouts[1] = address(0x6102);
        payouts[2] = address(0x6103);
        BlindEvaluator evaluator =
            new BlindEvaluator(escrow, signers, payouts, 2, ADMIN, 10 minutes);

        uint256 budget = 1_000_000;
        usdc.mint(CLIENT, budget);
        vm.startPrank(CLIENT);
        usdc.approve(address(escrow), budget);
        uint256 jobId = escrow.createJob(
            PROVIDER, address(evaluator), block.timestamp + 1 days, "", address(0)
        );
        escrow.setBudget(jobId, budget, "");
        escrow.fund(jobId, budget, "");
        vm.stopPrank();
        vm.prank(PROVIDER);
        escrow.submit(jobId, bytes32(uint256(1)), "");

        bool[3] memory passes = [p1, p2, p3];
        bytes32[3] memory hashes = [h1, h2, h3];
        for (uint256 i = 0; i < 3; ++i) {
            vm.prank(signers[i]);
            try evaluator.vote(jobId, passes[i], hashes[i]) {} catch {}
        }

        bool majorityPass =
            (p1 && p2 && h1 == h2) || (p1 && p3 && h1 == h3) || (p2 && p3 && h2 == h3);
        if (usdc.balanceOf(PROVIDER) > 0) {
            assertTrue(majorityPass);
            assertEq(usdc.balanceOf(PROVIDER), budget);
        }
    }

    /// A pool never lets more whitehats in than it has rewards for.
    function check_poolNeverOverbooks(uint8 maxWinners) public {
        vm.assume(maxWinners > 0 && maxWinners <= 3);
        address[] memory signers = new address[](1);
        signers[0] = EVALUATOR;
        address[] memory payouts = new address[](1);
        payouts[0] = address(0x6101);
        BlindEvaluator evaluator =
            new BlindEvaluator(escrow, signers, payouts, 1, ADMIN, 10 minutes);
        BountyPool pool = new BountyPool(escrow, evaluator);
        uint256 payout = 1_000_000;
        usdc.mint(CLIENT, payout * maxWinners);
        vm.startPrank(CLIENT);
        usdc.approve(address(pool), type(uint256).max);
        uint256 poolId = pool.createPool(
            keccak256("spec"), "", payout, maxWinners, block.timestamp + 1 days, 1 hours, 0, 0, 0
        );
        vm.stopPrank();

        uint256 opened;
        for (uint160 i = 1; i <= 4; ++i) {
            vm.prank(address(0x1000 + i));
            try pool.open(poolId) {
                ++opened;
            } catch {}
        }
        assertEq(opened, maxWinners);
        assertEq(usdc.balanceOf(address(escrow)), payout * maxWinners);
    }

    function _threeSigners() internal pure returns (address[] memory signers) {
        signers = new address[](3);
        signers[0] = address(0x5101);
        signers[1] = address(0x5102);
        signers[2] = address(0x5103);
    }

    function _threePayouts() internal pure returns (address[] memory payouts) {
        payouts = new address[](3);
        payouts[0] = address(0x6101);
        payouts[1] = address(0x6102);
        payouts[2] = address(0x6103);
    }

    /// Evaluation fee split across majority voters sums exactly to `fee`, for pass and reject.
    function check_feeSplitExact(uint64 fee) public {
        vm.assume(fee > 0);
        _verifyFeeSplit(fee, true);
        _verifyFeeSplit(fee, false);
    }

    function _verifyFeeSplit(uint64 fee, bool pass) internal {
        BlindEvaluator evaluator =
            new BlindEvaluator(escrow, _threeSigners(), _threePayouts(), 2, ADMIN, 10 minutes);
        BountyPool pool = new BountyPool(escrow, evaluator);

        uint256 poolId;
        {
            uint256 payout = 1_000_000;
            usdc.mint(CLIENT, payout + fee);
            vm.startPrank(CLIENT);
            usdc.approve(address(pool), type(uint256).max);
            poolId = pool.createPool(
                keccak256("spec"), "", payout, 1, block.timestamp + 1 days, 1 hours, fee, fee, fee
            );
            vm.stopPrank();
        }

        usdc.mint(PROVIDER, fee);
        vm.startPrank(PROVIDER);
        usdc.approve(address(pool), fee);
        uint256 jobId = pool.open(poolId);
        escrow.submit(jobId, bytes32(uint256(1)), "");
        vm.stopPrank();

        vm.prank(address(0x5101));
        evaluator.vote(jobId, !pass, bytes32(uint256(2)));
        vm.prank(address(0x5102));
        evaluator.vote(jobId, pass, bytes32(uint256(3)));
        vm.prank(address(0x5103));
        evaluator.vote(jobId, pass, bytes32(uint256(3)));
        pool.release(jobId);

        assertEq(pool.claimable(address(0x6101)), 0);
        assertEq(pool.claimable(address(0x6102)) + pool.claimable(address(0x6103)), fee);
    }

    /// Rotating a signer slot after it voted never allows a second vote in that slot on the same job.
    function check_rotationNeverAllowsDoubleVotePerSlot(bool p1, bool p2, bytes32 h1, bytes32 h2)
        public
    {
        vm.assume(h1 != bytes32(0) && h2 != bytes32(0));
        BlindEvaluator evaluator =
            new BlindEvaluator(escrow, _threeSigners(), _threePayouts(), 2, ADMIN, 10 minutes);

        usdc.mint(CLIENT, 1_000_000);
        vm.startPrank(CLIENT);
        usdc.approve(address(escrow), 1_000_000);
        uint256 jobId = escrow.createJob(
            PROVIDER, address(evaluator), block.timestamp + 1 days, "", address(0)
        );
        escrow.setBudget(jobId, 1_000_000, "");
        escrow.fund(jobId, 1_000_000, "");
        vm.stopPrank();
        vm.prank(PROVIDER);
        escrow.submit(jobId, bytes32(uint256(1)), "");

        vm.prank(address(0x5101));
        evaluator.vote(jobId, p1, h1);

        address replacement = address(0x5199);
        vm.prank(ADMIN);
        evaluator.proposeRotation(
            address(0x5101), replacement, address(0x6199), bytes32(uint256(9))
        );
        vm.warp(block.timestamp + 10 minutes);
        evaluator.applyRotation();

        vm.prank(replacement);
        try evaluator.vote(jobId, p2, h2) {
            assertTrue(false);
        } catch {}
        assertEq(evaluator.settledKey(jobId), bytes32(0));
    }
}
