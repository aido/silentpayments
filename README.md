# CLN Silent Payments Plug-in (Experimental ⚠️)

A lightweight, experimental Python plug-in for Core Lightning (CLN) that introduces BIP352 (Silent Payments) support directly to your node.


> [!WARNING]
> **The Derivation Compromise (Read Before Use)**
>
> This plug-in uses a **non-standard key derivation path**. CLN's hardware security module (`hsmd`) strictly locks away the master seed and currently cannot perform the necessary BIP352 ECDH tweaks or natively sign Silent Payment outputs.
>
> **The Workaround:**
>
> We rely on the CLN `makesecret` RPC to deterministically derive a 32-byte secret (using the tweak `bip352_silent_payments`). We then use *that* generated secret as our master BIP32 seed.
>
> **The Consequence (Heed this well):**
>
> These keys are strictly tethered to this specific plug-in's `makesecret` sandbox. **If you take your 24-word node recovery phrase and enter it into Sparrow Wallet or any other BIP352-compatible wallet, IT WILL NOT SEE THESE FUNDS.**
>
> *Do not put life-changing amounts of Bitcoin into this plug-in. It is highly experimental.*

---

## Prerequisites

* **Python 3.13+**
* **Core Lightning (CLN)** running and fully synced.
* **Bitcoin Core (`bitcoind`)** running with `bitcoin-cli` accessible.

> [!NOTE]
> The plug-in relies on CLN's configurations like `bitcoin-datadir` and `bitcoin-rpcport` to locate and use `bitcoin-cli` for block scanning and fee estimation.


## Installation

1. **Download the script**
   Place the script into your CLN node's plug-in directory (or wherever you prefer to keep custom plug-ins).

2. **Install Python dependencies**
   ```bash
   pip3 install pyln-client bip-utils bip32 pytest
   ```

3. **Make the script executable**
   ```bash
   chmod +x silent_payments.py
   ```

4. **Start the plugin**
   You can start it dynamically via the CLN command line:
   ```bash
   lightning-cli plugin start /absolute/path/to/silent_payments
   ```
   Or have it load automatically by adding it to your `lightningd` config file:
   ```text
   plugin=/absolute/path/to/silent_payments
   ```

---

## How it Works

* **Database Isolation:** The plug-in creates its own `silentpayments.sqlite3` database in your `lightning_dir` to safely track UTXOs, spends, and labels without touching the main CLN database.
* **Background Scanning:** As new blocks arrive, the plug-in fires up `bitcoin-cli getblock <hash> 3` and scans them in a background thread to spot any payments matching your derived Silent Payment address.
* **Dynamic Fee Selection:** Built-in integration with `bitcoin-cli estimatesmartfee` handles custom fee rates dynamically (supporting "urgent", "normal", or "slow" targets).

> [!NOTE]
> The plug-in must call `bitcoin-cli` directly instead of using CLN's built-in `bcli` wrapper, because `bcli` does not currently support the verbosity level `3` required to fetch full transaction details.


## Usage

When the plug-in initialises, it will automatically derive your Silent Payment address and log it. You can check your CLN logs to confirm it's awake and to grab your `sp1...` or `tsp1...` address:

```bash
tail -f ~/.lightning/bitcoin/log | grep plugin-silent_payments
```

You can interact with the plug-in using the following `lightning-cli` commands:

### `spnewaddr`
Returns your node's deterministic Silent Payment address.
```bash
lightning-cli spnewaddr
```

### `splistfunds`
Shows available Silent Payment UTXOs and your total balance.
```bash
lightning-cli splistfunds
```

### `spwithdraw`
Send funds from your Silent Payment balance to an external address.
**Usage:** `lightning-cli spwithdraw <destination> <satoshi> [feerate]`
```bash
lightning-cli spwithdraw bc1q... 50000 normal
```

### `sprescan`
Scans historical blocks for missed Silent Payment UTXOs.
**Usage:** `lightning-cli sprescan <start_height> [end_height]`
```bash
lightning-cli sprescan 800000 810000
```

---

## Testing

The tests use the exact same test vectors as the official BIP352 reference tests. To run them, just `cd` into the plugin directory and fire up `pytest`:

```bash
cd /path/to/your/plugin/directory
pytest
```
