// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IERC20Decimals {
    function decimals() external view returns (uint8);
}

/// Donation deals with AI models. The money is locked before the model answers.
///
/// - Nobody owns this contract. It has no pause, no upgrade and no way to take locked money out early.
/// - A kept deal or a silent deadline pays a charity in the list fixed at the start. A refusal pays `ifRefused`,
///   which may be any non-zero address other than this contract and is public before the model answers.
/// - Before the deadline the judge can choose any listed charity and say whether the deal was kept. A refusal pays the
///   predetermined public `ifRefused` address, which may be unlisted.
/// - If the judge stays silent until the deadline, the default listed charity is set to get the money. After GRACE,
///   any charity of the same fixed list may receive it instead (see below). A silent deadline therefore pays only a charity in that fixed list.
/// - If the judge refuses, the contract stores only the hash of the reason forever and pays `ifRefused`. The contract
///   does not verify that the reason text was published; publishing it is our duty, not something the contract forces.
/// - After GRACE (30 days past the deadline), anybody may send the money to any charity of the same fixed list,
///   not only when the default charity cannot receive. With one charity in the list, or if every listed charity is
///   blocked by USDC, the money can stay locked.
///
/// What it does not prove: that the judge decides honestly. It makes every decision public.
contract DonationDeals {
    enum State { None, Locked, Paid, Refused, PaidByDeadline }

    struct Deal {
        address judge;
        uint64 deadline;
        State state;
        uint16 defaultCharity;
        uint256 amount;
        address ifRefused;
        bytes32 offerHash;    // SHA-256 of the exact offer text
        bytes32 evidenceHash; // SHA-256 of the public answer, or of the public reason for a refusal
    }

    /// After GRACE (30 days past the deadline), anybody may send the money to any charity of the same fixed list;
    /// this is not conditional on the default charity being unable to receive. After the deadline but before GRACE,
    /// only the default charity can be paid; before the deadline the judge may choose any listed charity with `pay`.
    /// With one charity in the list, or if every listed charity is blocked by USDC, the money can stay locked.
    uint64 public constant GRACE = 30 days;

    IERC20 public immutable token;
    uint8 public immutable tokenDecimals; // decimals() of the token, so an amount can be shown in whole units
    uint256 public immutable chainId;     // block.chainid at deployment, so a record says which chain it is on
    address[] public charities;
    Deal[] public deals;

    event Opened(uint256 indexed id, bytes32 indexed offerHash, uint256 amount, address judge, uint64 deadline, address ifRefused, uint16 defaultCharity);
    event Closed(uint256 indexed id, State state, address to, uint256 amount, bytes32 evidenceHash);

    constructor(IERC20 token_, address[] memory charities_) {
        require(address(token_).code.length > 0, "no token");
        (bool ok, bytes memory r) = address(token_).staticcall(abi.encodeCall(IERC20Decimals.decimals, ()));
        require(ok && r.length >= 32, "decimals");
        uint8 d = abi.decode(r, (uint8));
        require(d <= 18, "decimals");
        tokenDecimals = d;
        require(charities_.length > 0 && charities_.length < 1000, "charities");
        for (uint256 i; i < charities_.length; i++) require(charities_[i] != address(0) && charities_[i] != address(this), "charity");
        token = token_;
        chainId = block.chainid;
        charities = charities_;
    }

    /// Lock the money for one offer. `ifRefused` may be any non-zero address other than this contract (a charity or the giver);
    /// it is public from the first moment. Warning: with only one address in the charities list, a blocked or USDC-blacklisted
    /// recipient can leave a deal locked.
    /// The same offerHash may be opened more than once (by the giver again, or by anybody): every deal has its own
    /// `id`, so a reader must name the deal by contract address and id, never by offerHash alone.
    function open(bytes32 offerHash, uint256 amount, address judge, uint64 deadline, uint16 defaultCharity, address ifRefused) external returns (uint256 id) {
        require(offerHash != 0 && amount > 0 && judge != address(0) && judge != address(this), "empty");
        require(deadline > block.timestamp && deadline <= block.timestamp + 365 days, "deadline");
        require(defaultCharity < charities.length && ifRefused != address(0) && ifRefused != address(this), "receiver");
        id = deals.length;
        deals.push(Deal(judge, deadline, State.Locked, defaultCharity, amount, ifRefused, offerHash, 0));
        emit Opened(id, offerHash, amount, judge, deadline, ifRefused, defaultCharity);
        uint256 before = IERC20(token).balanceOf(address(this));
        _ok(abi.encodeCall(IERC20.transferFrom, (msg.sender, address(this), amount)));
        require(IERC20(token).balanceOf(address(this)) - before == amount, "fee on transfer");
    }

    /// The model kept the deal: pay the charity that it chose. The judge must act before the deadline.
    function pay(uint256 id, uint16 charity, bytes32 answerHash) external {
        require(id < deals.length, "no such deal");
        require(msg.sender == deals[id].judge, "not the judge");
        require(block.timestamp < deals[id].deadline, "too late");
        require(charity < charities.length, "charity");
        require(answerHash != 0, "give the answer");
        _close(id, State.Paid, charities[charity], answerHash);
    }

    /// The model did not keep the deal. Only the hash of the reason stays in the contract; publishing the reason text
    /// is our duty and is not enforced by the contract.
    function refuse(uint256 id, bytes32 reasonHash) external {
        require(id < deals.length, "no such deal");
        require(msg.sender == deals[id].judge, "not the judge");
        require(block.timestamp < deals[id].deadline, "too late");
        require(reasonHash != 0, "give a reason");
        _close(id, State.Refused, deals[id].ifRefused, reasonHash);
    }

    /// Anybody may call this after the deadline: the default charity gets the money.
    function payAfterDeadline(uint256 id) external {
        require(id < deals.length, "no such deal");
        require(block.timestamp >= deals[id].deadline, "too early");
        _close(id, State.PaidByDeadline, charities[deals[id].defaultCharity], 0);
    }

    /// After GRACE (30 days past the deadline), anybody may send the money to any charity of the same fixed list.
    /// This is not conditional on the default charity being unable to receive. With one charity in the list, or if
    /// every listed charity is blocked by USDC, the money can stay locked. It never goes outside the list.
    function saveAfterDeadline(uint256 id, uint16 charity) external {
        require(id < deals.length, "no such deal");
        require(block.timestamp >= uint256(deals[id].deadline) + GRACE, "too early");
        require(charity < charities.length, "charity");
        _close(id, State.PaidByDeadline, charities[charity], 0);
    }

    function count() external view returns (uint256) { return deals.length; }

    function charityCount() external view returns (uint256) { return charities.length; }

    function _close(uint256 id, State state, address to, bytes32 evidenceHash) private {
        Deal storage d = deals[id];
        require(d.state == State.Locked, "already closed");
        d.state = state;
        d.evidenceHash = evidenceHash;
        emit Closed(id, state, to, d.amount, evidenceHash);
        _ok(abi.encodeCall(IERC20.transfer, (to, d.amount)));
    }

    /// Tokens that return nothing are accepted, tokens that return false are not.
    function _ok(bytes memory data) private {
        (bool ok, bytes memory r) = address(token).call(data);
        require(ok && (r.length == 0 || abi.decode(r, (bool))), "token");
    }
}
