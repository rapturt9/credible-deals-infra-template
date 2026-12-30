// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// A USDC-like token: 6 decimals, returns true/false, and a blacklist makes transfers revert (as USDC does).
contract UsdCoin {
    uint8 public constant decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public blacklisted;
    bool public broken;
    function mint(address to, uint256 n) external { balanceOf[to] += n; }
    function approve(address s, uint256 n) external { allowance[msg.sender][s] = n; }
    function setBroken() external { broken = true; }
    function blacklist(address who, bool on_) external { blacklisted[who] = on_; }
    function transfer(address to, uint256 n) external returns (bool) {
        if (broken) return false;
        require(!blacklisted[msg.sender] && !blacklisted[to], "blacklisted");
        balanceOf[msg.sender] -= n; balanceOf[to] += n; return true;
    }
    function transferFrom(address f, address to, uint256 n) external returns (bool) {
        require(!blacklisted[f] && !blacklisted[to], "blacklisted");
        allowance[f][msg.sender] -= n; balanceOf[f] -= n; balanceOf[to] += n; return true;
    }
}

/// A token that keeps 1% of every transfer. Not USDC: the point is that the contract must not trust `amount`.
contract FeeCoin {
    uint8 public constant decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    function mint(address to, uint256 n) external { balanceOf[to] += n; }
    function approve(address s, uint256 n) external { allowance[msg.sender][s] = n; }
    function transfer(address to, uint256 n) external returns (bool) {
        balanceOf[msg.sender] -= n; balanceOf[to] += n - (n / 100); return true;
    }
    function transferFrom(address f, address to, uint256 n) external returns (bool) {
        allowance[f][msg.sender] -= n; balanceOf[f] -= n; balanceOf[to] += n - (n / 100); return true;
    }
}

/// A token that calls back into the deal contract during a transfer (like an ERC-777 hook).
contract ReenterCoin {
    uint8 public constant decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    address public target;
    uint256 public targetId;
    mapping(uint256 => uint256) public successesByCall;
    uint256 public attempts;
    uint256 public successes;
    bool private inside;
    function mint(address to, uint256 n) external { balanceOf[to] += n; }
    function approve(address s, uint256 n) external { allowance[msg.sender][s] = n; }
    function setTarget(address t, uint256 id) external { target = t; targetId = id; }
    function transfer(address to, uint256 n) external returns (bool) {
        balanceOf[msg.sender] -= n; balanceOf[to] += n;
        if (target != address(0) && !inside) {
            inside = true; attempts++;
            (bool ok,) = target.call(abi.encodeWithSignature("payAfterDeadline(uint256)", targetId));
            if (ok) { successes++; successesByCall[targetId]++; }
            inside = false;
        }
        return true;
    }
    function transferFrom(address f, address to, uint256 n) external returns (bool) {
        allowance[f][msg.sender] -= n; balanceOf[f] -= n; balanceOf[to] += n; return true;
    }
}
