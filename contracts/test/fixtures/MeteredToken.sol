// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @notice Evaluator test asset: every `balanceOf` call changes state, so a measurement that keeps
///         its writes would shift every later reading.
contract MeteredToken {
    mapping(address => uint256) private balances;
    uint256 public reads;

    function mint(address to, uint256 amount) external {
        balances[to] += amount;
    }

    function balanceOf(address account) external returns (uint256) {
        reads += 1;
        return balances[account] + reads;
    }
}
