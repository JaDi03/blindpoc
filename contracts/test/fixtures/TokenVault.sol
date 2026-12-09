// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @notice Evaluator test target: an ERC-20 vault whose `sweep` lacks an owner check on purpose.
contract TokenVault {
    IERC20 public immutable token;
    address public immutable owner;
    mapping(address => uint256) public deposits;

    constructor(IERC20 token_) {
        token = token_;
        owner = msg.sender;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        require(token.transferFrom(msg.sender, address(this), amount), "transfer failed");
    }

    function withdraw(uint256 amount) external {
        deposits[msg.sender] -= amount;
        require(token.transfer(msg.sender, amount), "transfer failed");
    }

    function sweep(address to) external {
        require(token.transfer(to, token.balanceOf(address(this))), "transfer failed");
    }
}
