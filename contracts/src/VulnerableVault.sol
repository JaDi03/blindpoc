// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @title VulnerableVault
/// @notice Demo target for BlindPoC bounties on Arc Testnet. It holds native USDC and is
///         vulnerable on purpose: never deposit real funds.
/// @dev The bug: `transfer` reads both balances before writing, so a transfer to yourself
///      credits `amount` without any deposit. Expected rule: the vault balance always covers
///      the sum of user balances.
contract VulnerableVault {
    mapping(address => uint256) public balanceOf;

    event Deposited(address indexed account, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);
    event Transferred(address indexed from, address indexed to, uint256 amount);

    error InsufficientBalance();
    error TransferFailed();

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) external {
        uint256 balance = balanceOf[msg.sender];
        if (balance < amount) revert InsufficientBalance();
        balanceOf[msg.sender] = balance - amount;
        emit Withdrawn(msg.sender, amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    function transfer(address to, uint256 amount) external {
        uint256 fromBalance = balanceOf[msg.sender];
        uint256 toBalance = balanceOf[to];
        if (fromBalance < amount) revert InsufficientBalance();
        balanceOf[msg.sender] = fromBalance - amount;
        balanceOf[to] = toBalance + amount;
        emit Transferred(msg.sender, to, amount);
    }
}
