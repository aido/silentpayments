#!/usr/bin/env python3

import json
import pytest
import copy
from coincurve import PublicKey, PrivateKey
import json

# Import the internal functions from the plugin script
from silentpayments import SECP256K1_N, _calculate_silent_payment, _get_ecdh_point, _tagged_hash

def test_bip352_receiving_vectors():
    # Load the official test vectors
    with open("send_and_receive_test_vectors.json", "r") as f:
        vectors = json.load(f)

    for group in vectors:
        for test in group.get("receiving", []):
            given = test["given"]
            expected = test["expected"]

            # Deep copy the inputs so we don't accidentally mutate the original data loop
            tx_inputs = copy.deepcopy(given["vin"])

            # Sanitise inputs to match the dictionary structure expected by the plugin
            for vin in tx_inputs:
                # If scriptSig is a flat string, convert it to the expected {"hex": "..."} dict
                if "scriptSig" in vin and isinstance(vin["scriptSig"], str):
                    raw_sig_hex = vin["scriptSig"]
                    vin["scriptSig"] = {"hex": raw_sig_hex}

                # If txinwitness is a string, wrap it in a list so it's not lost
                if "txinwitness" in vin and isinstance(vin["txinwitness"], str):
                    if vin["txinwitness"] == "":
                        vin["txinwitness"] = []
                    else:
                        vin["txinwitness"] = [vin["txinwitness"]]

            # Reformat expected outputs into scriptPubKeys
            taproot_outputs = []
            for i, out_pub in enumerate(given["outputs"]):
                script_pubkey = f"5120{out_pub}"
                taproot_outputs.append((i, script_pubkey, 100000)) # 100k sats dummy amount

            scan_priv = bytes.fromhex(given["key_material"]["scan_priv_key"])
            spend_priv = bytes.fromhex(given["key_material"]["spend_priv_key"])

            # Derive compressed spend pubkey using coincurve (returns bytes)
            spend_pub = PrivateKey(spend_priv).public_key.format(compressed=True)

            # Derive the labels from the indices provided in the JSON
            prepared_labels = []
            for m in given.get("labels", []):
                # Derive the scalar using the BIP0352/Label tag
                label_scalar_bytes = _tagged_hash("BIP0352/Label", scan_priv + m.to_bytes(4, 'big'))
                label_scalar_int = int.from_bytes(label_scalar_bytes, 'big') % SECP256K1_N

                # Derive the public key (label_pub = scalar * G)
                label_pub = PublicKey.from_valid_secret(label_scalar_int.to_bytes(32, 'big'))

                prepared_labels.append({
                    'pub': label_pub,
                    'scalar': label_scalar_int
                })

            # Run plugin's maths
            matches = _calculate_silent_payment(
                tx_inputs,
                taproot_outputs,
                scan_priv,
                spend_pub,
                prepared_labels
            )

            # Safely fetch the expected outputs, defaulting to an empty list
            expected_outputs = expected.get("outputs", [])

            if expected_outputs:
                assert len(matches) == len(expected_outputs), "Mismatch in number of found outputs"

                expected_data = [
                    (out["pub_key"], out["priv_key_tweak"])
                    for out in expected_outputs
                ]

                for match in matches:
                    found_pubkey = match[1]
                    found_tweak = match[3].hex()

                    assert (found_pubkey, found_tweak) in expected_data, \
                        f"Unexpected match found: pubkey={found_pubkey}, tweak={found_tweak}"
            elif "n_outputs" in expected:
                expected_count = expected["n_outputs"]
                assert len(matches) == expected_count, f"Expected {expected_count} matches, but found {len(matches)}"
            else:
                # Only assert zero if no n_outputs is provided
                assert len(matches) == 0, "Found matches when none were expected"
