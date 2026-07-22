#!/usr/bin/env python3

import os
import threading
import subprocess
import json
import hashlib
import sqlite3
import decimal
from pyln.client import Plugin
from coincurve import PublicKey, PrivateKey
from bip32 import BIP32
import base58

plugin = Plugin()

# ==============================================================================
# IMPORTANT NOTE ON THE BIP 352 DERIVATION COMPROMISE
# ==============================================================================
# CLN's hardware security module daemon (hsmd) strictly locks away the master
# seed. It cannot currently perform BIP 352 ECDH tweaks, nor can it sign
# Silent Payment outputs natively (see hsm_control.c).
#
# THE COMPROMISE: We use the CLN `makesecret` RPC to derive a 32-byte secret
# deterministically. We then use THAT secret as our master seed for BIP 32.
#
# THE CONSEQUENCE: These keys are NOT standard. If you take your 24-word node
# recovery phrase and put it into Sparrow or another BIP 352 wallet, IT WILL
# NOT SEE THESE FUNDS. These addresses are strictly tethered to this CLN
# plug-in's `makesecret` sandbox.
#
# Hopefully, future versions of CLN will add native BIP 352 support to hsmd,
# but until then, this is the safest way to build this without modifying C code.
# ==============================================================================

# --- GLOBALS ---
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SCAN_PRIV = None
SPEND_PRIV = None
SPEND_PUB = None
SP_ADDRESS = None
BITCOIN_CLI_ARGS = ["bitcoin-cli"]

def _init_db(plugin):
    """Sets up the SQLite database to track our Silent Payment UTXOs."""
    db_path = os.path.join(plugin.lightning_dir, "silentpayments.sqlite3")
    conn = sqlite3.connect(db_path, timeout=10.0)
    cursor = conn.cursor()

    # Enable Write-Ahead Logging for concurrent read/writes
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA synchronous=NORMAL;")

    # Create a table for our UTXOs
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS utxos (
            txid TEXT,
            vout INTEGER,
            satoshi INTEGER,
            pubkey TEXT,
            tweak TEXT,
            status INTEGER DEFAULT 0,
            spending_txid TEXT,
            block_height INTEGER,
            block_hash TEXT,
            PRIMARY KEY (txid, vout)
        )
    ''')

    # Create a table for our labels
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS labels (
            label_index INTEGER PRIMARY KEY,
            label_pubkey_hex TEXT,
            label_scalar_hex TEXT
        )
    ''')

    # Handle safe migration for existing databases
    cursor.execute("PRAGMA table_info(utxos)")
    cols = [c[1] for c in cursor.fetchall()]
    try:
        if 'status' not in cols:
            cursor.execute("ALTER TABLE utxos ADD COLUMN status INTEGER DEFAULT 0")
            # Map old is_spent=1 to confirmed spent (3)
            cursor.execute("UPDATE utxos SET status = 3 WHERE is_spent = 1")
        if 'spending_txid' not in cols:
            cursor.execute("ALTER TABLE utxos ADD COLUMN spending_txid TEXT")
        if 'block_height' not in cols:
            cursor.execute("ALTER TABLE utxos ADD COLUMN block_height INTEGER")
        if 'block_hash' not in cols:
            cursor.execute("ALTER TABLE utxos ADD COLUMN block_hash TEXT")
    except sqlite3.OperationalError:
        pass
    conn.commit()
    conn.close()
    plugin.log(f"Database sorted and ready at {db_path}")

def _bech32_polymod(values):
    generator = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk

def _bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]

def _convertbits(data, frombits, tobits, pad=True):
    acc, bits, ret = 0, 0, []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret

def _bech32m_encode(hrp, data):
    BECH32M_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    BECH32M_CONST = 0x2bc830a3

    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ BECH32M_CONST
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + '1' + ''.join([BECH32M_CHARSET[d] for d in (data + checksum)])

def _tagged_hash(tag: str, msg: bytes) -> bytes:
    """Generates a standard BIP 340 tagged hash."""
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()

def _get_witness_stack(vin):
    witness = vin.get('txinwitness', [])
    
    # Handle the "wrapped string" case from your test script
    if isinstance(witness, list):
        if len(witness) == 1 and isinstance(witness[0], str):
            witness_hex = witness[0]
        else:
            # It's already a list of items (or empty), return as is
            return witness
    elif isinstance(witness, str):
        witness_hex = witness
    else:
        return []

    if not witness_hex:
        return []
        
    #   Parse the raw witness hex string into actual items
    data = bytes.fromhex(witness_hex)
    ptr = 0
    items = []
    
    # The first byte is the number of stack items
    if ptr >= len(data): return []
    num_items = data[ptr]
    ptr += 1
    
    for _ in range(num_items):
        if ptr >= len(data): break
        # Each item is [length byte] [data]
        item_len = data[ptr]
        ptr += 1
        item = data[ptr : ptr + item_len]
        items.append(item.hex())
        ptr += item_len
        
    return items

def _extract_pubkey(vin: dict) -> bytes:
    prevout = vin.get('prevout', {})
    prevout_spk = prevout.get('scriptPubKey', {}).get('hex', '').lower()
    if not prevout_spk: return None

    # Get the stack using the universal parser
    witness_stack = _get_witness_stack(vin)

    # P2TR (Taproot)
    if prevout_spk.startswith('5120') and len(prevout_spk) == 68:
        # Key-path spend: Exactly 1 item (the signature)
        if len(witness_stack) != 1: return None 
        try:
            xonly = bytes.fromhex(prevout_spk[4:])
            pubkey = b'\x02' + xonly
            PublicKey(pubkey)
            return pubkey
        except Exception: return None

    # P2WPKH (Native SegWit)
    if prevout_spk.startswith('0014') and len(prevout_spk) == 44:
        if len(witness_stack) >= 2:
            try:
                # Pubkey is the last item
                pubkey = bytes.fromhex(witness_stack[-1])
                if len(pubkey) == 33 and pubkey[0] in (0x02, 0x03):
                    return pubkey
            except ValueError: pass
        return None

    # P2SH-P2WPKH (Wrapped SegWit)
    if prevout_spk.startswith('a914') and len(prevout_spk) == 46:
        script_sig = vin.get('scriptSig', {}).get('hex', '').lower()

        # Redeem script must be a P2WPKH witness program
        if not script_sig.startswith('160014') or len(script_sig) != 46:
            return None

        if witness_stack and len(witness_stack) >= 2:
            try:
                pubkey = bytes.fromhex(witness_stack[-1])

                if len(pubkey) == 33 and pubkey[0] in (0x02, 0x03):
                    return pubkey
                
                # BIP352: Uncompressed pubkeys must be ignored
                if len(pubkey) == 65 and pubkey[0] == 0x04:
                    return None

            except ValueError:
                pass

        return None

    # P2PKH (Legacy)
    if prevout_spk.startswith('76a914') and len(prevout_spk) == 50:
        script_sig_hex = vin.get('scriptSig', {}).get('hex', '').lower()

        if not script_sig_hex:
            return None

        try:
            script_sig = bytes.fromhex(script_sig_hex)
        except ValueError:
            return None

        # Extract the expected 20-byte pubkey hash from the prevout scriptPubKey
        # 76a914 <20 bytes> 88ac
        expected_pkh = bytes.fromhex(prevout_spk[6:46])
        
        i = 0
        while i < len(script_sig):
            push_data = None
            opcode = script_sig[i]
            
            # OP_1 to OP_PUSHDATA4 (0x01 to 0x4e)
            if 0 < opcode <= 0x4b:
                push_len = opcode
                i += 1
                if i + push_len <= len(script_sig):
                    push_data = script_sig[i:i+push_len]
                i += push_len
            elif opcode == 0x4c:
                i += 1
                if i + 1 <= len(script_sig):
                    push_len = script_sig[i]
                    i += 1
                    if i + push_len <= len(script_sig):
                        push_data = script_sig[i:i+push_len]
                    i += push_len
                else:
                    break
            elif opcode == 0x4d:
                i += 1
                if i + 2 <= len(script_sig):
                    push_len = int.from_bytes(script_sig[i:i+2], 'little')
                    i += 2
                    if i + push_len <= len(script_sig):
                        push_data = script_sig[i:i+push_len]
                    i += push_len
                else:
                    break
            elif opcode == 0x4e:
                i += 1
                if i + 4 <= len(script_sig):
                    push_len = int.from_bytes(script_sig[i:i+4], 'little')
                    i += 4
                    if i + push_len <= len(script_sig):
                        push_data = script_sig[i:i+push_len]
                    i += push_len
                else:
                    break
            else:
                # Skip non-data-push opcodes (OP_IF, OP_DROP, OP_ENDIF, etc.)
                i += 1
            
            # If we found a 33-byte compressed pubkey push, hash it and verify
            if push_data and len(push_data) == 33 and push_data[0] in (0x02, 0x03):
                import hashlib
                sha256_hash = hashlib.sha256(push_data).digest()
                h160 = hashlib.new('ripemd160')
                h160.update(sha256_hash)
                
                if h160.digest() == expected_pkh:
                    return push_data

        return None

    return None

def _get_ecdh_point(pub_key, scalar_a, scalar_b):
    """
    Computes P = pub_key * (scalar_a * scalar_b)
    """
    # The combined scalar is (hash * priv_key) % N
    combined_scalar = (scalar_a * scalar_b) % SECP256K1_N
    
    # Multiplication (Point * Scalar)
    return pub_key.multiply(combined_scalar.to_bytes(32, 'big'))

def _calculate_silent_payment(tx_inputs, taproot_outputs, scan_priv_bytes, spend_pub_bytes, prepared_labels):
    matches = []
    input_pubkeys = []
    smallest_outpoint = None
    has_segwit_gt_1 = False

    for vin in tx_inputs:
        if 'coinbase' in vin:
            continue

        prevout = vin.get('prevout', {})
        spk = prevout.get('scriptPubKey', {}).get('hex', '')

        # Skip transactions containing witness version > 1 outputs
        if spk and 4 <= len(spk) <= 84:
            try:
                if 0x52 <= int(spk[:2], 16) <= 0x60:
                    has_segwit_gt_1 = True
            except ValueError:
                pass
        
        # BIP-352 outpoint serialization:
        # txid (little-endian) || vout (uint32 little-endian)
        txid_bytes = bytes.fromhex(vin['txid'])[::-1]
        vout_bytes = vin['vout'].to_bytes(4, 'little')
        outpoint = txid_bytes + vout_bytes

        if smallest_outpoint is None or outpoint < smallest_outpoint:
            smallest_outpoint = outpoint
        

        pubkey = _extract_pubkey(vin)
        if pubkey:
            input_pubkeys.append(pubkey)

    if smallest_outpoint is None:
        return []

    if has_segwit_gt_1 or not input_pubkeys:
        return []

    # A = sum of all eligible input public keys
    try:
        input_pubkeys.sort()

        a_sum_pubkey = PublicKey.combine_keys(
            [PublicKey(pk) for pk in input_pubkeys]
        )
    except Exception as e:
            return []

    # input_hash = H("BIP0352/Inputs", outpointL || A)
    input_hash_bytes = _tagged_hash(
        "BIP0352/Inputs",
        smallest_outpoint + a_sum_pubkey.format(compressed=True)
    )

    # Shared secret:
    # S = A * (scan_priv * input_hash)
    b_scan_int = int.from_bytes(scan_priv_bytes, 'big')
    input_hash_int = int.from_bytes(input_hash_bytes, 'big')
    if input_hash_int >= SECP256K1_N:
        return []

    combined_scalar = (b_scan_int * input_hash_int) % SECP256K1_N
    if combined_scalar == 0:
        return []

    # Multiply the input sum 'A' by the scalar
    ecdh_point = _get_ecdh_point(a_sum_pubkey, input_hash_int, b_scan_int)

    outputs_to_check = {}

    for idx, out_hex, amt in taproot_outputs:
        try:
            out_bytes = bytes.fromhex(out_hex)
        except ValueError:
            continue

        if len(out_bytes) == 34 and out_bytes[:2] == b'\x51\x20':
            x_only_key = out_bytes[2:]
        elif len(out_bytes) == 32:
            x_only_key = out_bytes
        else:
            continue

        outputs_to_check.setdefault(x_only_key, []).append((idx, amt))
        
    k = 0
    spend_point = PublicKey(spend_pub_bytes)

    while outputs_to_check and k < 2323:
        # t_k = H("BIP0352/SharedSecret", ecdh_point || ser32(k))
        t_k_bytes = _tagged_hash(
            "BIP0352/SharedSecret",
            ecdh_point.format(compressed=True) + k.to_bytes(4, 'big')
        )
        
        t_k_int = int.from_bytes(t_k_bytes, 'big') % SECP256K1_N
        
        # Wrap the heavy logic in this 'if'
        if t_k_int != 0:
            # t_k * G
            tweak_point = PublicKey.from_valid_secret(t_k_int.to_bytes(32, 'big'))
            
            # P_k = B_spend + t_k*G
            P_k = PublicKey.combine_keys([spend_point, tweak_point])
            P_k_xonly = P_k.format(compressed=True)[1:]

            # Check for Standard Payment
            if P_k_xonly in outputs_to_check:
                for idx, amt in outputs_to_check.pop(P_k_xonly):
                    matches.append((idx, P_k_xonly.hex(), amt, t_k_bytes))

            # Check for Labeled Payments
            for label in prepared_labels:
                # P_km = P_k + Label_Pub
                P_km = PublicKey.combine_keys([P_k, label['pub']])
                P_km_xonly = P_km.format(compressed=True)[1:]

                if P_km_xonly in outputs_to_check:
                    # Private Key Tweak = (t_k_scalar + label_scalar) % N
                    full_tweak_int = (t_k_int + label['scalar']) % SECP256K1_N
                    full_tweak_bytes = full_tweak_int.to_bytes(32, 'big')

                    for idx, amt in outputs_to_check.pop(P_km_xonly):
                        matches.append((idx, P_km_xonly.hex(), amt, full_tweak_bytes))
        k += 1

    return matches

def _reconcile_utxos(plugin):
    """Reconcile our UTXOs against the chain state to handle reorgs and external spends."""
    db_path = os.path.join(plugin.lightning_dir, "silentpayments.sqlite3")
    if not os.path.exists(db_path):
        return
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT txid, vout FROM utxos WHERE status IN (0, 2)")
        rows = cursor.fetchall()
        for txid, vout in rows:
            cmd = BITCOIN_CLI_ARGS + ['gettxout', txid, str(vout)]
            try:
                res = subprocess.check_output(cmd).decode('utf-8').strip()
                if not res: # Empty means not in UTXO set
                    cursor.execute("UPDATE utxos SET status = 3 WHERE txid = ? AND vout = ?", (txid, vout))
            except Exception:
                pass
        conn.commit()
    except Exception as e:
        plugin.log(f"Reconciliation error: {e}")
    finally:
        conn.close()

def _get_labels(plugin):
    """Loads labels from the DB once."""
    prepared_labels = []
    conn = sqlite3.connect(os.path.join(plugin.lightning_dir, "silentpayments.sqlite3"))
    cursor = conn.cursor()
    cursor.execute("SELECT label_pubkey_hex, label_scalar_hex FROM labels")
    for pub_hex, scalar_hex in cursor.fetchall():
        prepared_labels.append({
            "pub": PublicKey(bytes.fromhex(pub_hex)),
            "scalar": int.from_bytes(bytes.fromhex(scalar_hex), 'big')
        })
    conn.close()
    return prepared_labels
    
def _process_block_background(plugin, height, block_hash):
    """Fetches the block via subprocess and scans it in a background thread."""
    if not SCAN_PRIV or not SPEND_PUB:
        return # Keys haven't initialised yet

    try:
        # ======================================================================
        # NOTE: Why subprocess and not CLN's internal `bcli` plug-in?
        # ======================================================================
        # CLN's `bcli` is completely locked down. It only exposes 5 hardcoded
        # commands to the RPC interface. Worse, for block fetching, its internal
        # C code strictly hardcodes `getblock` to verbosity "0" (raw hex).
        # For BIP 352 Silent Payments, we need verbosity "3" so bitcoind
        # resolves the prevout scriptPubKeys for all inputs automatically.
        # ======================================================================
        cmd = BITCOIN_CLI_ARGS + ['getblock', block_hash, '3']
        raw_json = subprocess.check_output(cmd, stderr=subprocess.STDOUT)
        block_data = json.loads(raw_json.decode('utf-8'))
    except subprocess.CalledProcessError as e:
        plugin.log(f"Ah shite, bitcoin-cli failed: {e.output.decode('utf-8').strip()}", level="error")
        return
    except json.JSONDecodeError:
        plugin.log(f"Failed to parse JSON from bitcoin-cli for block {height}", level="error")
        return

    if not block_data or 'tx' not in block_data:
        plugin.log(f"Block {height} came back empty.", level="warn")
        return

    # Load labels ONCE before the block loop starts
    prepared_labels = _get_labels(plugin)
    
    match_count = 0
    for tx in block_data['tx']:
        taproot_outputs = []
        for vout in tx.get('vout', []):
            spk = vout.get('scriptPubKey', {}).get('hex', '')
            if spk.startswith('5120') and len(spk) == 68:
                # We now grab the vout index, the pubkey, and convert BTC to sats exactly
                n = vout.get('n')
                satoshi = int(decimal.Decimal(str(vout.get('value', 0))) * 100_000_000)
                taproot_outputs.append((n, spk[4:], satoshi))

        if not taproot_outputs:
            continue

        input_pubkeys = []
        for vin in tx.get('vin', []):
            if 'coinbase' in vin:
                continue
            pubkey_bytes = _extract_pubkey(vin)
            if pubkey_bytes:
                input_pubkeys.append(pubkey_bytes)

        if taproot_outputs and input_pubkeys:
            matches = _calculate_silent_payment(
                tx.get('vin', []),
                taproot_outputs,
                SCAN_PRIV,
                SPEND_PUB,
                prepared_labels
            )

            for vout_idx, pubkey_hex, amount, tweak_bytes in matches:
                # Convert the raw bytes into a hex string so SQLite can save it easily
                tweak_hex = tweak_bytes.hex()
                plugin.log(f"Deadly! Found {amount} sats for us in tx {tx['txid']}")
                _save_utxo(plugin, tx['txid'], vout_idx, amount, pubkey_hex, tweak_hex, height, block_hash)
                match_count += 1

    try:
        _reconcile_utxos(plugin)
    except Exception as e:
        plugin.log(f"Failed to reconcile UTXOs after block {height}: {e}", level="error")

    plugin.log(f"Finished scanning block {height}. Found {match_count} payments.")

def _setup_node_keys(plugin):
    """Derives the silent payment keys dynamically from the CLN hsm_secret."""
    global SCAN_PRIV, SPEND_PRIV, SPEND_PUB, SP_ADDRESS

    # Get a deterministic 32-byte secret from hsmd.
    tweak = hashlib.sha256(b"bip352_silent_payments").hexdigest()
    try:
        secret_resp = plugin.rpc.makesecret(hex=tweak)
        node_sp_seed = bytes.fromhex(secret_resp['secret'])
    except Exception as e:
        plugin.log(f"Failed to derive secret from hsmd: {e}", level="error")
        return

    # Use this deterministic secret as the master BIP32 seed
    master_node = BIP32.from_seed(node_sp_seed)

    # Derive keys (assuming coin_type=0 for mainnet structure in our sandbox)
    scan_path = "m/352'/0'/0'/1'/0"
    spend_path = "m/352'/0'/0'/0'/0"

    SCAN_PRIV = master_node.get_privkey_from_path(scan_path)
    SPEND_PRIV = master_node.get_privkey_from_path(spend_path)

    # SPEND_PUB needs to be the raw 33-byte compressed public key bytes
    SPEND_PUB = PrivateKey(SPEND_PRIV).public_key.format(compressed=True)
    scan_pub = PrivateKey(SCAN_PRIV).public_key.format(compressed=True)

    # Generate the Bech32m Address
    payload = scan_pub + SPEND_PUB
    data5 = _convertbits(list(payload), 8, 5)

    # Determine network to set the correct human-readable part (sp vs tsp)
    try:
        network = plugin.rpc.getinfo().get('network', 'bitcoin')
        hrp = "tsp" if network in ['testnet', 'signet'] else "sp"
    except Exception:
        hrp = "sp"

    SP_ADDRESS = _bech32m_encode(hrp, [0] + data5)
    plugin.log(f"Silent Payment Address successfully derived: {SP_ADDRESS}")

def _save_utxo(plugin, txid, vout, satoshi, pubkey, tweak_hex, block_height, block_hash):
    """Saves a matched UTXO into the database."""
    db_path = os.path.join(plugin.lightning_dir, "silentpayments.sqlite3")
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT OR IGNORE INTO utxos (txid, vout, satoshi, pubkey, tweak, status, block_height, block_hash)
        VALUES (?, ?, ?, ?, ?, 0, ?, ?)
    ''', (txid, vout, satoshi, pubkey, tweak_hex, block_height, block_hash))
    conn.commit()
    conn.close()
    plugin.log(f"Saved UTXO to DB: {satoshi} sats in {txid}:{vout}")

def _run_rescan(plugin, start_height, end_height):
    """Background worker that loops through historical blocks."""
    if not end_height:
        try:
            cmd = BITCOIN_CLI_ARGS + ['getblockcount']
            raw = subprocess.check_output(cmd)
            end_height = int(raw.decode('utf-8').strip())
        except Exception as e:
            plugin.log(f"Rescan failed to get current block height: {e}", level="error")
            return

    plugin.log(f"Starting rescan from block {start_height} to {end_height}. This might take a while...")

    blocks_scanned = 0
    for height in range(start_height, end_height + 1):
        try:
            # Get the block hash for this height
            cmd_hash = BITCOIN_CLI_ARGS + ['getblockhash', str(height)]
            block_hash = subprocess.check_output(cmd_hash).decode('utf-8').strip()

            # Feed it into our existing scanner function
            _process_block_background(plugin, height, block_hash)

            blocks_scanned += 1
            # Log a heartbeat every 100 blocks so we know it hasn't died
            if blocks_scanned % 100 == 0:
                plugin.log(f"Rescan progress: Scanned up to block {height}...")

        except Exception as e:
            plugin.log(f"Error rescanning block {height}: {e}", level="error")

    plugin.log(f"Rescan was an absolutely massive success! Caught up to block {end_height}.")

def _get_dynamic_feerate(plugin, feerate_param="normal"):
    """
    Parses the user's feerate parameter.
    If it's an integer, treats it as manual sat/vB.
    If it's a string (urgent, normal, slow), queries bitcoind for estimatesmartfee.
    Returns: integer representing satoshis per vByte.
    """
    try:
        # If the user passed a manual integer (e.g., 25), just use it.
        return int(feerate_param)
    except ValueError:
        pass  # It's a string, we need to estimate.

    target_blocks = 6  # Default 'normal'
    if feerate_param == "urgent":
        target_blocks = 1
    elif feerate_param == "normal":
        target_blocks = 6
    elif feerate_param == "slow":
        target_blocks = 144

    try:
        cmd = BITCOIN_CLI_ARGS + ['estimatesmartfee', str(target_blocks)]
        raw_json = subprocess.check_output(cmd, stderr=subprocess.STDOUT)
        est_data = json.loads(raw_json.decode('utf-8'))

        if 'feerate' not in est_data:
            plugin.log(f"estimatesmartfee failed, falling back to 10 sat/vB. Result: {est_data}", level="warn")
            return 10

        # bitcoind returns feerate in BTC per kilovbyte (1000 vbytes).
        # Convert BTC/kvB -> sats/vB
        btc_per_kvb = est_data['feerate']
        sats_per_vb = (btc_per_kvb * 100_000_000) / 1000

        # Ensure we never go below the 1 sat/vB dust relay threshold
        return max(1, int(sats_per_vb))

    except Exception as e:
        plugin.log(f"Failed to calculate dynamic fee: {e}. Falling back to 10 sat/vB.", level="error")
        return 10

def _get_tweaked_privkey_wif(master_spend_priv_bytes, tweak_hex, network='bitcoin'):
    """Adds the tweak to our master spend key and converts to WIF."""
    spend_int = int.from_bytes(master_spend_priv_bytes, 'big')
    tweak_int = int.from_bytes(bytes.fromhex(tweak_hex), 'big')

    # Elliptic curve scalar addition
    final_priv_int = (spend_int + tweak_int) % SECP256K1_N
    final_priv_bytes = final_priv_int.to_bytes(32, 'big')

    # Convert to WIF (Wallet Import Format)
    prefix = b'\xef' if network in ['testnet', 'signet'] else b'\x80'
    payload = prefix + final_priv_bytes + b'\x01' # 0x01 = compressed
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]

    return base58.b58encode(payload + checksum).decode()

def _create_and_sign_tx(plugin, cursor, destination: str, satoshi: int, feerate_param="normal"):
    """
    Shared helper to handle dynamic coin selection, fee estimation, and isolated signing.
    """
    # Resolve the fee rate (sat/vB)
    sats_per_vb = _get_dynamic_feerate(plugin, feerate_param)
    plugin.log(f"Building tx with fee rate: {sats_per_vb} sats/vB")

    # Coin Selection Loop
    cursor.execute("SELECT txid, vout, satoshi, pubkey, tweak FROM utxos WHERE status = 0")
    available_utxos = cursor.fetchall()

    selected_utxos = []
    gathered_sats = 0
    estimated_fee = 0

    for utxo in available_utxos:
        selected_utxos.append(utxo)
        gathered_sats += utxo[2]

        num_inputs = len(selected_utxos)
        num_outputs = 2 # Destination + Change (assuming we need change)
        estimated_vbytes = 10.5 + (num_inputs * 57.5) + (num_outputs * 43)
        estimated_fee = int(estimated_vbytes * sats_per_vb)

        if gathered_sats >= satoshi + estimated_fee:
            break

    if gathered_sats < satoshi + estimated_fee:
        raise ValueError(f"Insufficient balance. You have {gathered_sats} sats, tried to spend {satoshi} with {estimated_fee} fee.")

    change_sats = gathered_sats - satoshi - estimated_fee

    # Build Inputs and Outputs
    inputs = [{"txid": u[0], "vout": u[1]} for u in selected_utxos]
    outputs = {destination: satoshi / 100_000_000}  # bitcoin-cli expects BTC

    if change_sats > 546:  # Dust limit
        # Send change back to CLN internal wallet
        change_addr = plugin.rpc.newaddr()['bech32']
        outputs[change_addr] = change_sats / 100_000_000
    else:
        # If change is dust, we donate it to the miner fee
        estimated_fee += change_sats
        change_sats = 0

    # Create the raw transaction
    cmd_create = BITCOIN_CLI_ARGS + ['createrawtransaction', json.dumps(inputs), json.dumps(outputs)]
    raw_tx = subprocess.check_output(cmd_create).decode('utf-8').strip()

    # Prepare the Private Keys and UTXO info for signing
    network = plugin.rpc.getinfo().get('network', 'bitcoin')
    wifs = []
    prevtxs = []

    for txid, vout, amount, pubkey, tweak in selected_utxos:
        wif = _get_tweaked_privkey_wif(SPEND_PRIV, tweak, network)
        wifs.append(wif)
        prevtxs.append({
            "txid": txid,
            "vout": vout,
            "scriptPubKey": f"5120{pubkey}",
            "amount": amount / 100_000_000
        })

    # Sign it by pushing keys via standard input for secure process isolation
    cmd_sign = BITCOIN_CLI_ARGS + ['-stdin', 'signrawtransactionwithkey']
    stdin_data = f"{raw_tx}\n{json.dumps(wifs)}\n{json.dumps(prevtxs)}\n"

    sign_process = subprocess.Popen(cmd_sign, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stdout, stderr = sign_process.communicate(input=stdin_data.encode('utf-8'))

    if sign_process.returncode != 0:
        raise RuntimeError(f"Failed to sign tx: {stderr.decode('utf-8')}")

    sign_result = json.loads(stdout.decode('utf-8'))

    if not sign_result.get('complete'):
        raise RuntimeError("Failed to sign the transaction fully.", sign_result)

    signed_tx = sign_result['hex']

    # Test mempool acceptance before concluding the selection
    cmd_test = BITCOIN_CLI_ARGS + ['testmempoolaccept', json.dumps([signed_tx])]
    test_res_raw = subprocess.check_output(cmd_test)
    test_res = json.loads(test_res_raw.decode('utf-8'))
    if not test_res[0].get('allowed'):
        raise RuntimeError(f"Transaction failed mempool acceptance: {test_res[0].get('reject-reason')}")

    # Decode it so we have the txid and vout indices easily accessible
    cmd_decode = BITCOIN_CLI_ARGS + ['decoderawtransaction', signed_tx]
    decoded_tx = json.loads(subprocess.check_output(cmd_decode).decode('utf-8'))

    return signed_tx, decoded_tx, selected_utxos, estimated_fee, change_sats

@plugin.init()
def init(options, configuration, plugin, **kwargs):
    global BITCOIN_CLI_ARGS

    # Initialise the SQLite database
    _init_db(plugin)

    try:
        # Ask CLN for all its internal configurations
        config_resp = plugin.rpc.listconfigs()
        configs = config_resp.get('configs', config_resp)

        def get_conf(key):
            if key in configs:
                val = configs[key]
                if isinstance(val, dict):
                    return val.get('value_str') or val.get('value_int') or val.get('value_bool')
                return val
            return None

        # Grab the executable path
        cli_path = get_conf('bitcoin-cli')
        if cli_path:
            BITCOIN_CLI_ARGS = [str(cli_path)]

        # Append parameters dynamically
        for key, flag in [
            ('bitcoin-datadir', '-datadir'),
            ('bitcoin-rpcconnect', '-rpcconnect'),
            ('bitcoin-rpcport', '-rpcport'),
            ('bitcoin-rpcuser', '-rpcuser'),
            ('bitcoin-rpcpassword', '-rpcpassword')
        ]:
            val = get_conf(key)
            if val:
                BITCOIN_CLI_ARGS.append(f"{flag}={val}")

        safe_log = [arg if not arg.startswith('-rpcpassword') else '-rpcpassword=****' for arg in BITCOIN_CLI_ARGS]
        plugin.log(f"Configured bitcoin-cli command: {' '.join(safe_log)}")

    except Exception as e:
        plugin.log(f"Couldn't fetch configs from CLN, falling back to default bitcoin-cli: {e}", level="warn")

    try:
        # Setup the keys
        _setup_node_keys(plugin)
        plugin.log("Silent Payments plug-in is awake and listening!")
    except Exception as e:
        plugin.log(f"Couldn't derive the silent payment keys: {e}", level="warn")

@plugin.subscribe("block_added")
def on_block_added(plugin, block_added, **kwargs):
    block_hash = block_added.get('hash')
    height = block_added.get('height')

    t = threading.Thread(target=_process_block_background, args=(plugin, height, block_hash))
    t.daemon = True
    t.start()

@plugin.method("spnewaddr")
def sp_newaddr(plugin, **kwargs):
    """Returns your node's deterministic Silent Payment address."""
    if not SP_ADDRESS:
        return {"error": "Keys were not initialised correctly. Check the CLN logs."}

    return {
        "silent_payment_address": SP_ADDRESS,
        "warning": "COMPATIBILITY NOTICE: This address is deterministically tied to your CLN node's hsmd via 'makesecret'. If you import your node's 24-word seed phrase into a stand-alone wallet (like Sparrow), these funds will NOT appear. They must be managed via this plug-in.",
        "note": "This address will remain the same as long as you use the same node seed."
    }

@plugin.method("splistfunds")
def sp_listfunds(plugin, **kwargs):
    """
    Shows available Silent Payment UTXOs and total balance.
    """
    db_path = os.path.join(plugin.lightning_dir, "silentpayments.sqlite3")

    if not os.path.exists(db_path):
        return {"error": "Database not found. Let the plugin initialise first."}

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    cursor.execute("SELECT txid, vout, satoshi FROM utxos WHERE status = 0")
    rows = cursor.fetchall()
    conn.close()

    outputs = []
    total_sats = 0
    for row in rows:
        outputs.append({
            "txid": row[0],
            "vout": row[1],
            "amount_msat": row[2] * 1000,
            "status": "unspent"
        })
        total_sats += row[2]

    return {
        "outputs": outputs,
        "balance_sats": total_sats,
        "balance_btc": total_sats / 100_000_000
    }

@plugin.method("sprescan")
def sp_rescan(plugin, start_height: int, end_height: int = None, **kwargs):
    """
    Scans historical blocks for missed Silent Payment UTXOs.
    Usage: lightning-cli sprescan <start_height> [end_height]
    """
    try:
        start_height = int(start_height)
        if end_height is not None:
            end_height = int(end_height)
    except ValueError:
        return {"error": "Heights must be integers."}

    # Kick off the background thread so we don't block CLN
    t = threading.Thread(target=_run_rescan, args=(plugin, start_height, end_height))
    t.daemon = True
    t.start()

    return {
        "status": "Rescan started in the background.",
        "start_height": start_height,
        "end_height": end_height or "latest",
        "note": "Tail your CLN logs to watch the progress. Any found UTXOs will be added to your balance automatically."
    }

@plugin.method("spwithdraw")
def sp_withdraw(plugin, destination: str, satoshi: int, feerate: str = "normal", **kwargs):
    """
    Send funds from your Silent Payment balance to an external address.
    Usage: lightning-cli spwithdraw <destination> <satoshi> [feerate]
    """
    satoshi = int(satoshi)
    db_path = os.path.join(plugin.lightning_dir, "silentpayments.sqlite3")
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    try:
        cursor.execute("BEGIN IMMEDIATE")

        # Build and sign the tx using our shared engine
        signed_tx, decoded_tx, selected_utxos, estimated_fee, change_sats = _create_and_sign_tx(
            plugin, cursor, destination, satoshi, feerate
        )

        txid = decoded_tx['txid']

        # Mark as broadcast (status 2) and record spending txid before broadcasting
        for u in selected_utxos:
            cursor.execute("UPDATE utxos SET status = 2, spending_txid = ? WHERE txid = ? AND vout = ?", (txid, u[0], u[1]))
        conn.commit()

        # Broadcast it to the mempool
        cmd_send = BITCOIN_CLI_ARGS + ['sendrawtransaction', signed_tx]
        txid_broadcast = subprocess.check_output(cmd_send).decode('utf-8').strip()

        return {
            "status": "Success! Transaction broadcasted.",
            "txid": txid_broadcast,
            "amount_sent": satoshi,
            "fee_paid": estimated_fee,
            "change_returned": change_sats
        }

    except Exception as e:
        conn.rollback()
        if isinstance(e, ValueError):
            return {"error": str(e)}
        elif isinstance(e, RuntimeError):
            return {"error": e.args[0], "details": e.args[1] if len(e.args) > 1 else None}
        elif isinstance(e, subprocess.CalledProcessError):
            return {"error": "bitcoin-cli failed", "output": getattr(e, 'output', b'').decode('utf-8')}
        else:
            return {"error": str(e)}
    finally:
        conn.close()

@plugin.method("spfundchannel")
def sp_fundchannel(plugin, node_id: str, satoshi: int, feerate: str = "normal", **kwargs):
    """
    Directly funds a Lightning channel using your Silent Payment UTXOs.
    Usage: lightning-cli spfundchannel <id> <amount> [fee_rate]
    """
    satoshi = int(satoshi)
    db_path = os.path.join(plugin.lightning_dir, "silentpayments.sqlite3")
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    channel_started = False
    try:
        # Ask CLN to start the channel open process
        start_resp = plugin.rpc.fundchannel_start(id=node_id, amount=f"{satoshi}sats")
        funding_address = start_resp['funding_address']
        channel_started = True

        cursor.execute("BEGIN IMMEDIATE")

        # Build and sign the funding tx using our shared engine
        signed_tx, decoded_tx, selected_utxos, estimated_fee, change_sats = _create_and_sign_tx(
            plugin, cursor, funding_address, satoshi, feerate
        )

        # Find the exact vout index that belongs to our funding address
        funding_vout = None
        for vout_data in decoded_tx['vout']:
            if vout_data['scriptPubKey'].get('address') == funding_address:
                funding_vout = vout_data['n']
                break

        if funding_vout is None:
            raise ValueError("Couldn't find the funding output in the raw transaction!")

        txid = decoded_tx['txid']

        # Construct a PSBT as required by modern CLN
        cmd_psbt = BITCOIN_CLI_ARGS + ['converttopsbt', signed_tx]
        psbt_hex = subprocess.check_output(cmd_psbt).decode('utf-8').strip()

        # Tell CLN the funding transaction is locked in
        plugin.rpc.fundchannel_complete(id=node_id, psbt=psbt_hex)

        # Mark UTXOs as broadcast (status 2) with spending_txid
        for u in selected_utxos:
            cursor.execute("UPDATE utxos SET status = 2, spending_txid = ? WHERE txid = ? AND vout = ?", (txid, u[0], u[1]))
        conn.commit()

        # Broadcast it to the mempool post-commitment
        try:
            plugin.rpc.sendpsbt(psbt=psbt_hex)
        except Exception:
            # Fallback to direct raw broadcast if plugin.rpc.sendpsbt fails
            cmd_send = BITCOIN_CLI_ARGS + ['sendrawtransaction', signed_tx]
            subprocess.check_output(cmd_send)

        return {
            "status": "Deadly! Channel funded directly from Silent Payments.",
            "node_id": node_id,
            "funding_txid": txid,
            "satoshi": satoshi,
            "change_returned": change_sats
        }

    except Exception as e:
        conn.rollback()
        # If anything broke AFTER we started the channel, cancel it so we don't hang the peer
        if channel_started:
            try: plugin.rpc.fundchannel_cancel(id=node_id)
            except Exception: pass

        if isinstance(e, ValueError):
            return {"error": str(e)}
        elif isinstance(e, RuntimeError):
            return {"error": e.args[0], "details": e.args[1] if len(e.args) > 1 else None}
        elif isinstance(e, subprocess.CalledProcessError):
            return {"error": "bitcoin-cli failed", "output": getattr(e, 'output', b'').decode('utf-8')}
        else:
            return {"error": str(e)}
    finally:
        conn.close()

plugin.run()
