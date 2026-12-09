// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @notice Evaluator test target: a loan backed by collateral. The borrower locks `collateral` and
///         receives the same amount of `debtToken`, so the pool is covered.
contract CollateralLoan {
    IERC20 public immutable collateral;
    IERC20 public immutable debtToken;

    constructor(IERC20 collateral_, IERC20 debtToken_) {
        collateral = collateral_;
        debtToken = debtToken_;
    }

    function borrow(uint256 amount) external {
        require(collateral.transferFrom(msg.sender, address(this), amount), "collateral failed");
        require(debtToken.transfer(msg.sender, amount), "loan failed");
    }
}
