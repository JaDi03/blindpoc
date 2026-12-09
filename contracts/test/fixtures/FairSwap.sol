// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @notice Evaluator test target: a one-to-one swap. The caller hands over `tokenIn` and receives
///         the same amount of `tokenOut` from the pool, so nothing is broken.
contract FairSwap {
    IERC20 public immutable tokenIn;
    IERC20 public immutable tokenOut;

    constructor(IERC20 tokenIn_, IERC20 tokenOut_) {
        tokenIn = tokenIn_;
        tokenOut = tokenOut_;
    }

    function swap(uint256 amount) external {
        require(tokenIn.transferFrom(msg.sender, address(this), amount), "pull failed");
        require(tokenOut.transfer(msg.sender, amount), "pay failed");
    }
}
