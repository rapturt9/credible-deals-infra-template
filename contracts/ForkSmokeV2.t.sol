// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Mainnet-fork smoke test with the REAL USDC contract (0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48, 6 decimals).
// No real money and no key: the fork state is a copy of Ethereum mainnet, and the USDC comes from the
// Circle treasury contract (0x55FE002aefF02F77364de339a1292923A15844B8) by impersonation (vm.prank).
//
// Run:  FORK_URL=https://ethereum-rpc.publicnode.com forge test --match-path contracts/ForkSmokeV2.t.sol -vv
// Without FORK_URL the test returns at once and proves nothing (it is skipped by returning early).

import {DonationDeals, IERC20} from "./DonationDeals.sol";

interface IUsdc {
    function transfer(address, uint256) external returns (bool);
    function approve(address, uint256) external returns (bool);
    function balanceOf(address) external view returns (uint256);
}

interface VmFork {
    function createSelectFork(string calldata) external returns (uint256);
    function envOr(string calldata, string calldata) external view returns (string memory);
    function prank(address) external;
    function warp(uint256) external;
    function rollFork(uint256) external;
    function expectRevert(bytes calldata) external;
    function load(address, bytes32) external view returns (bytes32);
    function store(address, bytes32, bytes32) external;
}

contract ForkSmokeV2 {
    VmFork constant vm = VmFork(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant USDC = 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48;
    address constant CIRCLE_TREASURY = 0x55FE002aefF02F77364de339a1292923A15844B8; // holds USDC on mainnet
    uint256 constant USDC_SLOT = 9; // FiatTokenV2_2: mapping(address => uint256) _balanceAndBlacklistStates, bit 255 = blacklisted
    address constant JUDGE = address(0x1111);
    address constant C1 = address(0xC100);
    address constant C2 = address(0xC200);
    address constant IFREF = address(0xD000);
    address constant STRANGER = address(0x9999);
    bytes32 constant OFFER = 0x1111111111111111111111111111111111111111111111111111111111111111;
    bytes32 constant ANSWER = 0xaaaa000000000000000000000000000000000000000000000000000000000001;
    bytes32 constant REASON = 0xbbbb000000000000000000000000000000000000000000000000000000000001;
    uint256 constant ONE_USDC = 1_000_000; // 6 decimals

    function _fund(address who, uint256 amount) internal {
        vm.prank(CIRCLE_TREASURY);
        require(IUsdc(USDC).transfer(who, amount), "usdc transfer");
    }

    function _slotOf(address who) internal pure returns (bytes32) {
        return keccak256(abi.encode(who, USDC_SLOT));
    }

    function _blacklist(address who) internal {
        bytes32 s = _slotOf(who);
        uint256 v = uint256(vm.load(USDC, s));
        vm.store(USDC, s, bytes32(v | (uint256(1) << 255)));
        require(uint256(vm.load(USDC, s)) >> 255 == 1, "blacklisted");
    }

    function testForkSmoke_RealUsdcThreePathsAndTheFixes() public {
        string memory url = vm.envOr("FORK_URL", string(""));
        if (bytes(url).length == 0) return; // no fork url: nothing is proven here
        vm.createSelectFork(url);
        require(block.chainid == 1 || block.chainid == 31337, "fork of mainnet");

        address[] memory list = new address[](2);
        (list[0], list[1]) = (C1, C2);
        DonationDeals c = new DonationDeals(IERC20(USDC), list);
        require(address(c.token()) == USDC && c.tokenDecimals() == 6 && c.chainId() == block.chainid, "real usdc, 6 decimals");
        require(address(USDC).code.length > 0, "real usdc code");

        _fund(address(this), 5 * ONE_USDC);
        IUsdc(USDC).approve(address(c), 5 * ONE_USDC);
        uint64 end = uint64(block.timestamp + 7 days);

        // 1. open / pay: the model kept the deal, the judge pays the charity it chose
        uint256 keep = c.open(OFFER, ONE_USDC, JUDGE, end, 0, address(this));
        require(IUsdc(USDC).balanceOf(address(c)) == ONE_USDC, "locked before the answer");
        vm.prank(JUDGE);
        c.pay(keep, 1, ANSWER);
        require(IUsdc(USDC).balanceOf(C2) == ONE_USDC, "charity B paid 1 USDC");

        // 2. open / refuse: the hash of the public reason stays, the money goes to ifRefused
        uint256 ref = c.open(OFFER, ONE_USDC, JUDGE, end, 0, IFREF);
        vm.prank(JUDGE);
        c.refuse(ref, REASON);
        require(IUsdc(USDC).balanceOf(IFREF) == ONE_USDC, "ifRefused got 1 USDC");

        // 3. open / silence / deadline / pay: anybody pays the default charity
        uint256 silent = c.open(OFFER, ONE_USDC, JUDGE, end, 0, address(this));
        vm.warp(end);
        vm.prank(STRANGER);
        c.payAfterDeadline(silent);
        require(IUsdc(USDC).balanceOf(C1) == ONE_USDC, "default charity got 1 USDC");

        // 4. the fix: the judge can no longer pay after the deadline (attack 1 of Attacks.t.sol)
        uint256 late = c.open(OFFER, ONE_USDC, JUDGE, uint64(block.timestamp + 7 days), 0, address(this));
        uint64 lateEnd = uint64(block.timestamp + 7 days);
        vm.warp(lateEnd);
        vm.prank(JUDGE);
        vm.expectRevert("too late");
        c.pay(late, 1, ANSWER);
        vm.prank(STRANGER);
        c.payAfterDeadline(late);
        require(IUsdc(USDC).balanceOf(C1) == 2 * ONE_USDC, "default charity got the late deal too");

        // 5. the fix: a USDC-blacklisted default charity no longer locks the money for ever
        _blacklist(C1);
        uint256 stuck = c.open(OFFER, ONE_USDC, JUDGE, uint64(block.timestamp + 7 days), 0, address(this));
        uint64 stuckEnd = uint64(block.timestamp + 7 days);
        vm.warp(stuckEnd);
        vm.expectRevert("token");
        c.payAfterDeadline(stuck); // real USDC refuses the blacklisted address; _ok() says "token"
        vm.warp(uint256(stuckEnd) + 30 days);
        vm.prank(STRANGER);
        c.saveAfterDeadline(stuck, 1); // after the grace period: another charity of the same list
        require(IUsdc(USDC).balanceOf(C2) == 2 * ONE_USDC, "the rescued deal went to charity B");
        // the money never left the announced list and nothing is left in the contract
        require(IUsdc(USDC).balanceOf(address(c)) == 0, "no USDC stuck in the contract");
    }
}
