// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

interface IClaimTarget {
    function claim() external;
}

/// @notice ERC-20 mock that attempts to reenter `BountyPool.claim` during a transfer.
contract ReentrantToken is ERC20 {
    address public targetPool;
    address public attacker;
    bool public armed;

    constructor() ERC20("Reentrant Token", "REENT") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function arm(address pool_, address attacker_) external {
        targetPool = pool_;
        attacker = attacker_;
        armed = true;
    }

    function _update(address from, address to, uint256 value) internal override {
        super._update(from, to, value);
        if (armed && to == attacker) {
            armed = false;
            IClaimTarget(targetPool).claim();
        }
    }
}
