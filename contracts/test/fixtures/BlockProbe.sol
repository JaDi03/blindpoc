// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @notice Evaluator test asset: `record` stores one block value and `balanceOf` returns it, so a
///         run reports what the block environment looked like to the contract.
contract BlockProbe {
    uint256 public immutable which;
    uint256 private seen;

    constructor(uint256 which_) {
        which = which_;
    }

    function record() external {
        uint256 w = which;
        if (w == 0) seen = block.timestamp;
        else if (w == 1) seen = block.number;
        else if (w == 2) seen = block.gaslimit;
        else if (w == 3) seen = block.basefee;
        else if (w == 4) seen = block.blobbasefee;
        else if (w == 5) seen = block.prevrandao;
        else if (w == 6) seen = uint256(uint160(address(block.coinbase)));
        else if (w == 7) seen = block.chainid;
        else seen = uint256(blockhash(block.number - 1));
    }

    function balanceOf(address) external view returns (uint256) {
        return seen;
    }
}
