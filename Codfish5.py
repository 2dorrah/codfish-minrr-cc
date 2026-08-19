#!/usr/bin/env python3

import asyncio
import hashlib
import json
import signal
import struct
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from threading import Event, Lock

from blake3 import blake3


# ============================================================
# CODFISH CONFIGURATION
# ============================================================

NETWORK = "CODFISH-MAINNET"
VERSION = 1

API_HOST = "127.0.0.1"
API_PORT = 8443

CHAIN_FILE = Path(
    "data/mainnet/codfish.json"
)

BLOCK_INTERVAL = 60
BLOCK_REWARD = 50

# Litecoin-style Scrypt parameters.
SCRYPT_N = 1024
SCRYPT_R = 1
SCRYPT_P = 1
SCRYPT_DKLEN = 32

# Compact PoW target.
INITIAL_NBITS = 0x1e0ffff0

# External payload injection remains disabled.
ALLOW_REMOTE_PAYLOADS = False

STOP = Event()
CHAIN_LOCK = Lock()


# ============================================================
# BASIC HASHING
# ============================================================

def sha256(data):
    return hashlib.sha256(data).digest()


def double_sha256(data):
    return sha256(sha256(data))


def blake3_256(data):
    return blake3(data).digest(length=32)


def canonical(obj):
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


# ============================================================
# SCRYPT
# ============================================================

def scrypt_hash(data, salt=None):
    if salt is None:
        salt = data

    return hashlib.scrypt(
        password=data,
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )


# ============================================================
# nBits
# ============================================================

def nbits_to_target(nbits):

    exponent = nbits >> 24
    mantissa = nbits & 0x007fffff

    if exponent <= 3:
        target = mantissa >> (
            8 * (3 - exponent)
        )
    else:
        target = mantissa << (
            8 * (exponent - 3)
        )

    return target


def target_to_nbits(target):

    if target <= 0:
        raise ValueError("invalid target")

    size = (
        target.bit_length() + 7
    ) // 8

    if size <= 3:
        compact = target << (
            8 * (3 - size)
        )
    else:
        compact = target >> (
            8 * (size - 3)
        )

    compact &= 0x007fffff

    if compact & 0x00800000:
        compact >>= 8
        size += 1

    return (
        (size << 24)
        | compact
    ) & 0xffffffff


# ============================================================
# MERKLE ROOT
# ============================================================

def transaction_hash(transaction):
    return double_sha256(
        canonical(transaction)
    )


def merkle_root(transactions):

    if not transactions:
        return (
            b"\x00" * 32
        )

    layer = [
        transaction_hash(tx)
        for tx in transactions
    ]

    while len(layer) > 1:

        if len(layer) & 1:
            layer.append(layer[-1])

        layer = [
            double_sha256(
                layer[i] +
                layer[i + 1]
            )
            for i in range(
                0,
                len(layer),
                2,
            )
        ]

    return layer[0]


# ============================================================
# POW HEADER
# ============================================================

def make_header(
    version,
    previous_hash,
    merkle,
    timestamp,
    nbits,
    nonce,
):

    previous = bytes.fromhex(
        previous_hash
    )

    return struct.pack(
        "<I32s32sIII",
        version,
        previous,
        merkle,
        timestamp,
        nbits,
        nonce,
    )


def scrypt_pow(header):

    if len(header) != 80:
        raise ValueError(
            "PoW header must be 80 bytes"
        )

    return scrypt_hash(
        header,
        header,
    )


def valid_pow(header, nbits):

    target = nbits_to_target(
        nbits
    )

    digest = scrypt_pow(
        header
    )

    value = int.from_bytes(
        digest,
        "little",
    )

    return value <= target


# ============================================================
# CODFISH COMMITMENT
#
# BLAKE3
#   ↓
# SHA256
#   ↓
# SCRYPT
#   ↓
# BLAKE3
#   ↓
# CHECKSUM
# ============================================================

def codfish_commitment(
    previous_state,
    merkle,
    pow_hash,
):

    seed = (
        b"CODFISH-COMMITMENT|" +
        previous_state +
        merkle +
        pow_hash
    )

    a = blake3_256(seed)

    b = double_sha256(
        b"CODFISH-SHA256|" + a
    )

    c = scrypt_hash(
        b,
        b"CODFISH-SCRYPT",
    )

    final = blake3_256(
        b"CODFISH-FINAL|" +
        a +
        b +
        c
    )

    return {
        "blake3": a.hex(),
        "sha256": b.hex(),
        "scrypt": c.hex(),
        "commitment": final.hex(),
        "checksum": final[:4].hex(),
    }


# ============================================================
# MIRACLE / SYMBOLIC COMMITMENT
# ============================================================

def miracle_commitment(
    state,
    pow_hash,
    commitment,
    nonce,
):

    payload = (
        b"CODFISH-MIRACLE|" +
        state +
        pow_hash +
        commitment +
        nonce.to_bytes(
            4,
            "little",
        )
    )

    first = blake3_256(
        payload
    )

    second = double_sha256(
        first
    )

    final = blake3_256(
        second
    )

    return {
        "commitment":
            final.hex(),

        "verification":
            blake3(
                b"VERIFY|" + final
            ).hexdigest(),
    }


# ============================================================
# INTERNAL PAYLOAD
# ============================================================

def accept_payload(
    payload,
    remote=False,
):

    if remote and not ALLOW_REMOTE_PAYLOADS:
        return {
            "ok": False,
            "error":
                "remote payload injection disabled",
        }

    if not isinstance(payload, dict):
        return {
            "ok": False,
            "error":
                "payload must be an object",
        }

    return {
        "ok": True,
        "payload": payload,
    }


def create_internal_payload(
    height,
):

    payload = {
        "type":
            "CODFISH_INTERNAL",

        "network":
            NETWORK,

        "height":
            height,

        "timestamp":
            int(time.time()),
    }

    result = accept_payload(
        payload,
        remote=False,
    )

    if not result["ok"]:
        raise RuntimeError(
            result["error"]
        )

    return result["payload"]


# ============================================================
# BLOCK
# ============================================================

@dataclass
class Block:

    index: int
    timestamp: int
    previous_hash: str

    transactions: list

    nbits: int
    nonce: int

    merkle_root: str
    pow_hash: str

    state: str

    codfish_blake3: str
    codfish_sha256: str
    codfish_scrypt: str
    codfish_commitment: str
    codfish_checksum: str

    miracle: str
    miracle_verification: str


# ============================================================
# BLOCKCHAIN
# ============================================================

class Codfish:

    def __init__(self):

        self.chain = []
        self.pending = []

        CHAIN_FILE.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        if CHAIN_FILE.exists():

            self.load()

            if not self.validate():
                raise RuntimeError(
                    "stored chain invalid"
                )

        else:

            self.create_genesis()

    @property
    def latest(self):
        return self.chain[-1]

    # --------------------------------------------------------
    # STATE
    # --------------------------------------------------------

    def state_for(
        self,
        previous_state,
        transactions,
    ):

        payload = canonical({
            "network": NETWORK,
            "transactions":
                transactions,
            "previous_state":
                previous_state.hex(),
        })

        return blake3_256(
            b"CODFISH-STATE|" +
            previous_state +
            payload
        )

    # --------------------------------------------------------
    # GENESIS
    # --------------------------------------------------------

    def create_genesis(self):

        transactions = [{
            "type":
                "GENESIS",

            "network":
                NETWORK,

            "message":
                "CODFISH MAINNET GENESIS",
        }]

        merkle = merkle_root(
            transactions
        )

        previous_hash = (
            "00" * 32
        )

        previous_state = (
            b"\x00" * 32
        )

        timestamp = int(time.time())
        nonce = 0
        nbits = INITIAL_NBITS

        target = nbits_to_target(
            nbits
        )

        while not STOP.is_set():

            header = make_header(
                VERSION,
                previous_hash,
                merkle,
                timestamp,
                nbits,
                nonce,
            )

            digest = scrypt_pow(
                header
            )

            if int.from_bytes(
                digest,
                "little",
            ) <= target:
                break

            nonce += 1

        if STOP.is_set():
            raise RuntimeError(
                "genesis interrupted"
            )

        state = self.state_for(
            previous_state,
            transactions,
        )

        commitment = codfish_commitment(
            previous_state,
            merkle,
            digest,
        )

        miracle = miracle_commitment(
            previous_state,
            digest,
            bytes.fromhex(
                commitment["commitment"]
            ),
            nonce,
        )

        self.chain = [
            Block(
                index=0,
                timestamp=timestamp,
                previous_hash=previous_hash,
                transactions=transactions,
                nbits=nbits,
                nonce=nonce,
                merkle_root=merkle.hex(),
                pow_hash=digest.hex(),
                state=state.hex(),
                codfish_blake3=
                    commitment["blake3"],
                codfish_sha256=
                    commitment["sha256"],
                codfish_scrypt=
                    commitment["scrypt"],
                codfish_commitment=
                    commitment["commitment"],
                codfish_checksum=
                    commitment["checksum"],
                miracle=
                    miracle["commitment"],
                miracle_verification=
                    miracle["verification"],
            )
        ]

        self.save()

        print(
            "[GENESIS] created"
        )

    # --------------------------------------------------------
    # TRANSACTION
    # --------------------------------------------------------

    def add_transaction(
        self,
        sender,
        recipient,
        amount,
    ):

        if amount <= 0:
            raise ValueError(
                "amount must be positive"
            )

        transaction = {
            "sender":
                sender,

            "recipient":
                recipient,

            "amount":
                amount,

            "timestamp":
                time.time(),
        }

        self.pending.append(
            transaction
        )

        return transaction

    # --------------------------------------------------------
    # MINING
    # --------------------------------------------------------

    def mine(self):

        transactions = list(
            self.pending
        )

        transactions.append(
            create_internal_payload(
                len(self.chain)
            )
        )

        transactions.append({
            "type":
                "MINING_REWARD",

            "sender":
                NETWORK,

            "recipient":
                "CODFISH-MINER",

            "amount":
                BLOCK_REWARD,

            "timestamp":
                time.time(),
        })

        merkle = merkle_root(
            transactions
        )

        previous_state = bytes.fromhex(
            self.latest.state
        )

        state = self.state_for(
            previous_state,
            transactions,
        )

        timestamp = int(time.time())
        nbits = self.latest.nbits
        nonce = 0

        target = nbits_to_target(
            nbits
        )

        print(
            f"[MINER] height={len(self.chain)}"
        )

        started = time.time()

        while not STOP.is_set():

            header = make_header(
                VERSION,
                self.latest.pow_hash,
                merkle,
                timestamp,
                nbits,
                nonce,
            )

            digest = scrypt_pow(
                header
            )

            if int.from_bytes(
                digest,
                "little",
            ) <= target:
                break

            nonce += 1

        if STOP.is_set():
            return False

        commitment = codfish_commitment(
            previous_state,
            merkle,
            digest,
        )

        miracle = miracle_commitment(
            previous_state,
            digest,
            bytes.fromhex(
                commitment["commitment"]
            ),
            nonce,
        )

        block = Block(
            index=len(self.chain),
            timestamp=timestamp,
            previous_hash=
                self.latest.pow_hash,
            transactions=transactions,
            nbits=nbits,
            nonce=nonce,
            merkle_root=merkle.hex(),
            pow_hash=digest.hex(),
            state=state.hex(),
            codfish_blake3=
                commitment["blake3"],
            codfish_sha256=
                commitment["sha256"],
            codfish_scrypt=
                commitment["scrypt"],
            codfish_commitment=
                commitment["commitment"],
            codfish_checksum=
                commitment["checksum"],
            miracle=
                miracle["commitment"],
            miracle_verification=
                miracle["verification"],
        )

        with CHAIN_LOCK:

            self.chain.append(block)
            self.pending.clear()
            self.save()

        elapsed = (
            time.time() - started
        )

        print(
            f"[BLOCK] height={block.index} "
            f"nonce={nonce} "
            f"time={elapsed:.3f}s"
        )

        print(
            f"[POW] {block.pow_hash}"
        )

        print(
            f"[COMMIT] "
            f"{block.codfish_commitment}"
        )

        return True

    # --------------------------------------------------------
    # VALIDATION
    # --------------------------------------------------------

    def validate(self):

        if not self.chain:
            return False

        for i, block in enumerate(
            self.chain
        ):

            if block.index != i:
                return False

            expected_merkle = (
                merkle_root(
                    block.transactions
                ).hex()
            )

            if (
                expected_merkle
                != block.merkle_root
            ):
                return False

            if i == 0:

                if block.previous_hash != (
                    "00" * 32
                ):
                    return False

                previous_state = (
                    b"\x00" * 32
                )

            else:

                previous = (
                    self.chain[i - 1]
                )

                if (
                    block.previous_hash
                    != previous.pow_hash
                ):
                    return False

                previous_state = (
                    bytes.fromhex(
                        previous.state
                    )
                )

            header = make_header(
                VERSION,
                block.previous_hash,
                bytes.fromhex(
                    block.merkle_root
                ),
                block.timestamp,
                block.nbits,
                block.nonce,
            )

            digest = scrypt_pow(
                header
            )

            if digest.hex() != (
                block.pow_hash
            ):
                return False

            if not valid_pow(
                header,
                block.nbits,
            ):
                return False

            commitment = (
                codfish_commitment(
                    previous_state,
                    bytes.fromhex(
                        block.merkle_root
                    ),
                    digest,
                )
            )

            if (
                commitment["commitment"]
                != block.codfish_commitment
            ):
                return False

            if (
                commitment["checksum"]
                != block.codfish_checksum
            ):
                return False

            miracle = miracle_commitment(
                previous_state,
                digest,
                bytes.fromhex(
                    block.codfish_commitment
                ),
                block.nonce,
            )

            if (
                miracle["commitment"]
                != block.miracle
            ):
                return False

        return True

    # --------------------------------------------------------
    # PERSISTENCE
    # --------------------------------------------------------

    def save(self):

        data = {
            "network": NETWORK,
            "version": VERSION,
            "pow": "SCRYPT",
            "nbits":
                nbits_hex(
                    self.latest.nbits
                ) if self.chain else None,
            "commitment":
                "BLAKE3-SHA256-SCRYPT-BLAKE3",
            "remote_payloads":
                ALLOW_REMOTE_PAYLOADS,
            "chain": [
                asdict(block)
                for block in self.chain
            ],
        }

        temporary = (
            CHAIN_FILE.with_suffix(
                ".tmp"
            )
        )

        temporary.write_text(
            json.dumps(
                data,
                indent=2,
            ),
            encoding="utf-8",
        )

        temporary.replace(
            CHAIN_FILE
        )

    def load(self):

        data = json.loads(
            CHAIN_FILE.read_text(
                encoding="utf-8"
            )
        )

        if data.get(
            "network"
        ) != NETWORK:

            raise RuntimeError(
                "network mismatch"
            )

        self.chain = [
            Block(**item)
            for item in data["chain"]
        ]


def nbits_hex(nbits):
    return f"{nbits:08x}"


# ============================================================
# LOCAL API
# ============================================================

async def send_json(
    writer,
    payload,
):

    writer.write(
        (
            json.dumps(
                payload,
                separators=(",", ":"),
            ) + "\n"
        ).encode()
    )

    await writer.drain()


async def handle_client(
    reader,
    writer,
    chain,
):

    try:

        while not STOP.is_set():

            line = (
                await reader.readline()
            )

            if not line:
                break

            try:
                request = json.loads(
                    line.decode()
                )
            except Exception:
                await send_json(
                    writer,
                    {
                        "ok": False,
                        "error":
                            "invalid JSON",
                    },
                )
                continue

            command = str(
                request.get(
                    "command",
                    "",
                )
            ).upper()

            if command == "PING":

                await send_json(
                    writer,
                    {
                        "ok": True,
                        "response":
                            "PONG",
                    },
                )

            elif command == "STATUS":

                await send_json(
                    writer,
                    {
                        "ok": True,
                        "network":
                            NETWORK,
                        "height":
                            len(chain.chain) - 1,
                        "pow":
                            "Scrypt",
                        "nbits":
                            nbits_hex(
                                chain.latest.nbits
                            ),
                        "commitment":
                            "BLAKE3-SHA256-SCRYPT-BLAKE3",
                        "api":
                            f"{API_HOST}:{API_PORT}",
                    },
                )

            elif command == "VALIDATE":

                await send_json(
                    writer,
                    {
                        "ok":
                            chain.validate(),
                    },
                )

            elif command == "GET_CHAIN":

                await send_json(
                    writer,
                    {
                        "ok": True,
                        "chain":
                            [
                                asdict(block)
                                for block
                                in chain.chain
                            ],
                    },
                )

            elif command == "MINE":

                success = chain.mine()

                await send_json(
                    writer,
                    {
                        "ok":
                            success,
                        "height":
                            len(chain.chain) - 1,
                    },
                )

            elif command == "PAYLOAD":

                # Explicit security boundary:
                # remote payload injection is rejected.

                await send_json(
                    writer,
                    {
                        "ok": False,
                        "error":
                            "external payload injection disabled",
                    },
                )

            else:

                await send_json(
                    writer,
                    {
                        "ok": False,
                        "error":
                            "unknown command",
                    },
                )

    finally:

        writer.close()

        try:
            await writer.wait_closed()
        except Exception:
            pass


async def run_api(chain):

    server = await asyncio.start_server(
        lambda reader, writer:
            handle_client(
                reader,
                writer,
                chain,
            ),
        API_HOST,
        API_PORT,
    )

    print(
        f"[API] listening on "
        f"{API_HOST}:{API_PORT}"
    )

    async with server:
        await server.serve_forever()


# ============================================================
# AUTOMATION
# ============================================================

def automate():

    print("=" * 64)
    print("CODFISH MAINNET AUTOMATION")
    print("=" * 64)
    print(
        f"NETWORK : {NETWORK}"
    )
    print(
        f"API     : {API_HOST}:{API_PORT}"
    )
    print(
        "POW     : SCRYPT"
    )
    print(
        "TARGET  : nBits"
    )
    print(
        "COMMIT  : BLAKE3 -> SHA256 -> SCRYPT -> BLAKE3"
    )
    print(
        "REMOTE PAYLOADS : DISABLED"
    )
    print("=" * 64)

    chain = Codfish()

    if not chain.validate():
        raise RuntimeError(
            "initial validation failed"
        )

    import threading

    api_thread = threading.Thread(
        target=lambda:
            asyncio.run(
                run_api(chain)
            ),
        daemon=True,
    )

    api_thread.start()

    while not STOP.is_set():

        try:

            print(
                f"[VALID] height="
                f"{len(chain.chain) - 1}"
            )

            if not chain.validate():
                raise RuntimeError(
                    "pre-mining validation failed"
                )

            chain.mine()

            if not chain.validate():
                raise RuntimeError(
                    "post-mining validation failed"
                )

            chain.save()

            STOP.wait(
                BLOCK_INTERVAL
            )

        except Exception as error:

            print(
                f"[ERROR] {error}"
            )

            STOP.wait(5)

    chain.save()

    print(
        "[CODFISH] shutdown complete"
    )


# ============================================================
# SIGNALS
# ============================================================

def shutdown(
    signum,
    frame,
):

    print(
        "\n[SHUTDOWN] requested"
    )

    STOP.set()


signal.signal(
    signal.SIGINT,
    shutdown,
)

signal.signal(
    signal.SIGTERM,
    shutdown,
)


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    automate()