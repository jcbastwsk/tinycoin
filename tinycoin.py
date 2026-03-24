#!/usr/bin/env python3
"""
tinycoin.py  —  Bitcoin-toy: PoW · UTXO · P2P · wallet persistence · Tkinter GUI
                 + reverse issuance (1 coin → doubles every 10 blocks)
                 + persistent auto-mining toggle
Requires: pip install cryptography

  python tinycoin.py                         # port 9000, new wallet.pem
  python tinycoin.py --port 9001 --peer localhost:9000
  python tinycoin.py --wallet alice.pem
"""

import argparse, hashlib, json, socket, threading, time
from pathlib import Path
from tkinter import *
from tkinter import scrolledtext, ttk, messagebox
from typing import Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey

# ── constants ──────────────────────────────────────────────────────────────────
DIFF             = 5    # difficulty after block 100
DIFF_BOOTSTRAP   = 9    # difficulty for first 100 blocks
DIFF_BOOTSTRAP_N = 100  # how long the hard phase lasts
READJ            = 10   # retarget every N blocks
TGTTIME          = 10   # seconds per block

# Reverse issuance: reward starts at 1 and doubles every REWARD_INTERVAL blocks
REWARD_START     = 1
REWARD_INTERVAL  = 10   # blocks per doubling
REWARD_CAP       = 8192 # prevent runaway inflation

def block_reward(height: int) -> int:
    """Anti-halving schedule: 1 → 2 → 4 → 8 … capped at REWARD_CAP."""
    era = height // REWARD_INTERVAL
    return min(REWARD_START * (2 ** era), REWARD_CAP)


# ── hashing ───────────────────────────────────────────────────────────────────
def d256(s: str) -> str:
    b = s.encode()
    return hashlib.sha256(hashlib.sha256(b).digest()).hexdigest()


# ── merkle ────────────────────────────────────────────────────────────────────
def merkle(ids: List[str]) -> str:
    if not ids:
        return d256("")
    n = list(ids)
    while len(n) > 1:
        if len(n) % 2:
            n.append(n[-1])
        n = [d256(n[i] + n[i + 1]) for i in range(0, len(n), 2)]
    return n[0]


# ── wallet ────────────────────────────────────────────────────────────────────
class Wallet:
    """ECDSA secp256k1 keypair with PEM persistence and P2PKH-style address."""

    def __init__(self, path: Optional[str] = None) -> None:
        p = Path(path) if path else None
        if p and p.exists():
            self._priv = serialization.load_pem_private_key(p.read_bytes(), password=None)
        else:
            self._priv = ec.generate_private_key(ec.SECP256K1())
            if p:
                p.write_bytes(self._priv.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ))
        self._pub = self._priv.public_key()

    @property
    def pubkey(self) -> str:
        return self._pub.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.CompressedPoint,
        ).hex()

    @property
    def address(self) -> str:
        return Wallet.addr_from(self.pubkey)

    def sign(self, data: str) -> str:
        return self._priv.sign(data.encode(), ec.ECDSA(hashes.SHA256())).hex()

    @staticmethod
    def addr_from(pubkey: str) -> str:
        raw = bytes.fromhex(pubkey)
        h   = hashlib.new("ripemd160", hashlib.sha256(raw).digest()).digest()
        return "1" + h.hex()

    @staticmethod
    def verify(pubkey: str, data: str, sig: str) -> bool:
        try:
            pub = EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256K1(), bytes.fromhex(pubkey)
            )
            pub.verify(bytes.fromhex(sig), data.encode(), ec.ECDSA(hashes.SHA256()))
            return True
        except Exception:
            return False


# ── transactions ──────────────────────────────────────────────────────────────
UTXOSet = Dict[Tuple[str, int], dict]   # (tx_id, idx) → {"amount", "address"}


class TxIn:
    def __init__(self, tx_id: str, idx: int, pubkey: str, sig: str = "") -> None:
        self.tx_id = tx_id; self.idx = idx; self.pubkey = pubkey; self.sig = sig

    def signable(self) -> str:
        return json.dumps({"tx_id": self.tx_id, "idx": self.idx, "pubkey": self.pubkey},
                          sort_keys=True)

    def d(self) -> dict:
        return {"tx_id": self.tx_id, "idx": self.idx, "pubkey": self.pubkey, "sig": self.sig}

    @classmethod
    def from_d(cls, d: dict) -> "TxIn":
        return cls(d["tx_id"], d["idx"], d["pubkey"], d.get("sig", ""))


class TxOut:
    def __init__(self, amount: float, address: str) -> None:
        self.amount = amount; self.address = address

    def d(self) -> dict:
        return {"amount": self.amount, "address": self.address}

    @classmethod
    def from_d(cls, d: dict) -> "TxOut":
        return cls(d["amount"], d["address"])


class Tx:
    def __init__(self, ins: List[TxIn], outs: List[TxOut],
                 coinbase: bool = False, ts: int = 0, tx_id: str = "") -> None:
        self.ins = ins; self.outs = outs; self.coinbase = coinbase
        self.ts     = ts or int(time.time())
        self.tx_id  = tx_id or self._id()

    def _id(self) -> str:
        return d256(json.dumps({
            "coinbase": self.coinbase, "ts": self.ts,
            "ins":  [i.d() for i in self.ins],
            "outs": [o.d() for o in self.outs],
        }, sort_keys=True))

    def d(self) -> dict:
        return {"tx_id": self.tx_id, "coinbase": self.coinbase, "ts": self.ts,
                "ins":  [i.d() for i in self.ins],
                "outs": [o.d() for o in self.outs]}

    @classmethod
    def from_d(cls, d: dict) -> "Tx":
        return cls([TxIn.from_d(i) for i in d["ins"]],
                   [TxOut.from_d(o) for o in d["outs"]],
                   d["coinbase"], d["ts"], d["tx_id"])

    def sign(self, wallet: Wallet) -> None:
        for i in self.ins:
            i.sig = wallet.sign(i.signable())
        self.tx_id = self._id()

    def valid(self, utxo: UTXOSet, height: int = 0) -> bool:
        if self.coinbase:
            return (not self.ins and len(self.outs) == 1
                    and self.outs[0].amount == block_reward(height))
        if not self.ins or not self.outs:
            return False
        total = 0.0
        for i in self.ins:
            prev = utxo.get((i.tx_id, i.idx))
            if not prev:                                            return False
            if not Wallet.verify(i.pubkey, i.signable(), i.sig):   return False
            if Wallet.addr_from(i.pubkey) != prev["address"]:      return False
            total += prev["amount"]
        return sum(o.amount for o in self.outs) <= total


# ── block ─────────────────────────────────────────────────────────────────────
class Block:
    def __init__(self, idx: int, txs: List[Tx], prev: str, diff: int,
                 ts: int = 0, nonce: int = 0, hash_: str = "") -> None:
        self.idx = idx; self.txs = txs; self.prev = prev; self.diff = diff
        self.ts     = ts or int(time.time())
        self.nonce  = nonce
        self.merkle = merkle([t.tx_id for t in txs])
        self.hash   = hash_ or self._h()

    def _h(self) -> str:
        return d256(json.dumps({"idx": self.idx, "prev": self.prev, "merkle": self.merkle,
                                "ts": self.ts, "diff": self.diff, "nonce": self.nonce},
                               sort_keys=True))

    def mine(self, progress=None) -> None:
        target = "0" * self.diff
        while not self.hash.startswith(target):
            self.nonce += 1
            self.hash   = self._h()
            if progress and self.nonce % 5_000 == 0:
                progress(self.nonce)

    def d(self) -> dict:
        return {"idx": self.idx, "hash": self.hash, "prev": self.prev,
                "merkle": self.merkle, "ts": self.ts, "diff": self.diff,
                "nonce": self.nonce, "txs": [t.d() for t in self.txs]}

    @classmethod
    def from_d(cls, d: dict) -> "Block":
        b = cls(d["idx"], [Tx.from_d(t) for t in d["txs"]], d["prev"],
                d["diff"], d["ts"], d["nonce"], d["hash"])
        b.merkle = d["merkle"]
        return b


# ── blockchain ────────────────────────────────────────────────────────────────
class Chain:
    def __init__(self, diff: int = DIFF) -> None:
        self.diff   = diff
        self.blocks: List[Block] = []
        self.pool:   List[Tx]    = []
        self.utxo:   UTXOSet     = {}
        self.lock    = threading.Lock()
        self._genesis()

    @property
    def tip(self)    -> Block: return self.blocks[-1]
    @property
    def height(self) -> int:   return len(self.blocks)

    def submit(self, tx: Tx) -> bool:
        with self.lock:
            if tx.valid(self.utxo):
                self.pool.append(tx)
                return True
        return False

    def _effective_diff(self, height: int) -> int:
        return DIFF_BOOTSTRAP if height < DIFF_BOOTSTRAP_N else self.diff

    def mine_block(self, addr: str, progress=None) -> Block:
        reward = block_reward(self.height)
        cb  = Tx([], [TxOut(reward, addr)], coinbase=True)
        sel, sc = [cb], dict(self.utxo)
        for tx in list(self.pool):
            if tx.valid(sc, self.height):
                sel.append(tx)
                for i in tx.ins:  sc.pop((i.tx_id, i.idx), None)
                for j, o in enumerate(tx.outs): sc[(tx.tx_id, j)] = o.d()
        b = Block(self.height, sel, self.tip.hash, self._effective_diff(self.height))
        b.mine(progress)
        with self.lock:
            if not self._accept(b):
                raise RuntimeError("mined block rejected")
            done = {t.tx_id for t in sel}
            self.pool = [t for t in self.pool if t.tx_id not in done]
        return b

    def _accept(self, b: Block) -> bool:
        if b.idx != self.height or b.prev != self.tip.hash: return False
        if b.hash != b._h():                                return False
        if b.diff != self._effective_diff(b.idx):           return False
        if not b.hash.startswith("0" * b.diff):             return False
        if b.merkle != merkle([t.tx_id for t in b.txs]):   return False
        if len([t for t in b.txs if t.coinbase]) != 1:     return False
        sc = dict(self.utxo)
        for tx in b.txs:
            if not tx.valid(sc, b.idx): return False
            for i in tx.ins:  sc.pop((i.tx_id, i.idx), None)
            for j, o in enumerate(tx.outs): sc[(tx.tx_id, j)] = o.d()
        self._commit(b)
        return True

    def _commit(self, b: Block) -> None:
        for tx in b.txs:
            for i in tx.ins:  self.utxo.pop((i.tx_id, i.idx), None)
            for j, o in enumerate(tx.outs): self.utxo[(tx.tx_id, j)] = o.d()
        self.blocks.append(b)
        if self.height % READJ == 0 and self.height >= DIFF_BOOTSTRAP_N:
            w = self.blocks[-READJ:]
            elapsed = max(1, w[-1].ts - w[0].ts)
            ratio   = (TGTTIME * READJ) / elapsed
            if ratio > 2:                       self.diff += 1
            elif ratio < 0.5 and self.diff > 1: self.diff -= 1

    def _genesis(self) -> None:
        # Unspendable burn address — no private key exists for this
        BURN = "1" + "0" * 39
        # Headline embedded like Satoshi's "The Times 03/Jan/2009…"
        HEADLINE = (
            "24/Mar/2026 Iran war escalates; missiles strike Israeli sites. "
            "Trump postpones Strait ultimatum. UK economy stalled."
        )
        cb = Tx([], [TxOut(block_reward(0), BURN)], coinbase=True, ts=0)
        cb.headline = HEADLINE   # cosmetic annotation
        g  = Block(0, [cb], "0" * 64, self.diff, ts=0)
        g.mine()
        # Commit block but then REMOVE the genesis UTXO — it's unspendable
        self._commit(g)
        for key in list(self.utxo):
            if self.utxo[key]["address"] == BURN:
                del self.utxo[key]

    def valid(self) -> bool:
        sc: UTXOSet = {}
        for i, b in enumerate(self.blocks):
            if (i == 0 and b.prev != "0" * 64) or \
               (i  > 0 and b.prev != self.blocks[i-1].hash): return False
            if b.hash != b._h():                              return False
            if not b.hash.startswith("0" * b.diff):           return False
            if len([t for t in b.txs if t.coinbase]) != 1:   return False
            for tx in b.txs:
                if not tx.valid(sc, b.idx): return False
                for inp in tx.ins:  sc.pop((inp.tx_id, inp.idx), None)
                for j, o in enumerate(tx.outs): sc[(tx.tx_id, j)] = o.d()
        return True

    def balance(self, addr: str) -> float:
        return sum(v["amount"] for v in self.utxo.values() if v["address"] == addr)

    def utxos_for(self, addr: str) -> List[tuple]:
        return [(tid, idx, v) for (tid, idx), v in self.utxo.items()
                if v["address"] == addr]


# ── p2p ───────────────────────────────────────────────────────────────────────
V, GB, BS, TX, BK = "version", "getblocks", "blocks", "tx", "block"


class P2P:
    def __init__(self, chain: Chain, port: int, on_event=None) -> None:
        self.chain    = chain
        self.port     = port
        self.on_event = on_event or (lambda m: None)
        self.peers: Dict[str, socket.socket] = {}
        self._lock    = threading.Lock()
        threading.Thread(target=self._server, daemon=True).start()

    def connect(self, host: str, port: int) -> None:
        try:
            s   = socket.socket(); s.connect((host, port))
            key = f"{host}:{port}"
            with self._lock: self.peers[key] = s
            self._send(s, {"type": V, "height": self.chain.height})
            threading.Thread(target=self._handle, args=(s, key), daemon=True).start()
            self.on_event(f"Connected to {key}")
        except Exception as e:
            self.on_event(f"Connect failed: {e}")

    def broadcast(self, msg: dict) -> None:
        dead = []
        with self._lock: items = list(self.peers.items())
        for k, s in items:
            try:    self._send(s, msg)
            except: dead.append(k)
        for k in dead:
            with self._lock: self.peers.pop(k, None)

    def _server(self) -> None:
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", self.port)); srv.listen(20)
        self.on_event(f"Listening on :{self.port}")
        while True:
            conn, addr = srv.accept()
            key = f"{addr[0]}:{addr[1]}"
            with self._lock: self.peers[key] = conn
            threading.Thread(target=self._handle, args=(conn, key), daemon=True).start()

    def _handle(self, s: socket.socket, key: str) -> None:
        buf = ""
        try:
            while chunk := s.recv(65536):
                buf += chunk.decode()
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    if line.strip():
                        self._dispatch(json.loads(line), s, key)
        except Exception:
            pass
        finally:
            with self._lock: self.peers.pop(key, None)
            self.on_event(f"Peer {key} disconnected")

    def _dispatch(self, msg: dict, s: socket.socket, key: str) -> None:
        t = msg.get("type")
        if t == V:
            self.on_event(f"Peer {key} height={msg.get('height')}")
            if msg.get("height", 0) < self.chain.height:
                self._send(s, {"type": GB})
        elif t == GB:
            self._send(s, {"type": BS, "blocks": [b.d() for b in self.chain.blocks]})
        elif t == BS:
            self._sync(msg.get("blocks", []))
        elif t == BK:
            b = Block.from_d(msg["block"])
            with self.chain.lock:
                if self.chain._accept(b):
                    self.on_event(f"Block #{b.idx} from {key}")
        elif t == TX:
            tx = Tx.from_d(msg["tx"])
            if self.chain.submit(tx):
                self.on_event(f"TX {tx.tx_id[:12]}… from {key}")

    def _sync(self, raw: list) -> None:
        if len(raw) <= self.chain.height:
            return
        blocks = [Block.from_d(d) for d in raw]
        sc: UTXOSet = {}
        for i, b in enumerate(blocks):
            if (i == 0 and b.prev != "0" * 64) or \
               (i  > 0 and b.prev != blocks[i-1].hash): return
            if b.hash != b._h():                         return
            if not b.hash.startswith("0" * b.diff):      return
            for tx in b.txs:
                if not tx.valid(sc, b.idx): return
                for inp in tx.ins:  sc.pop((inp.tx_id, inp.idx), None)
                for j, o in enumerate(tx.outs): sc[(tx.tx_id, j)] = o.d()
        with self.chain.lock:
            self.chain.blocks = blocks
            self.chain.utxo   = sc
        self.on_event(f"Synced to height {len(blocks)}")

    @staticmethod
    def _send(s: socket.socket, msg: dict) -> None:
        s.sendall((json.dumps(msg) + "\n").encode())


# ── gui ───────────────────────────────────────────────────────────────────────
BG, FG, ACC, GRN, ORG = "#0d0d1a", "#c0c0d0", "#2255aa", "#00cc66", "#ffaa00"


def launch_gui(chain: Chain, p2p: P2P, wallet: Wallet) -> None:
    root = Tk()
    root.title("tinycoin"); root.geometry("940x660"); root.configure(bg=BG)
    root.columnconfigure(0, weight=1); root.rowconfigure(1, weight=1)

    # ── top bar ───────────────────────────────────────────────────────────────
    bar = Frame(root, bg="#1a1a2e", pady=6)
    bar.grid(row=0, column=0, sticky="ew")
    addr_var   = StringVar(value=f"Addr: {wallet.address}")
    bal_var    = StringVar(value="Balance: 0")
    mine_var   = StringVar()
    reward_var = StringVar(value=f"next reward: {block_reward(1)}")
    Label(bar, textvariable=addr_var, bg="#1a1a2e", fg="#888",
          font=("Courier", 8)).pack(side=LEFT, padx=10)
    Label(bar, textvariable=bal_var,  bg="#1a1a2e", fg=GRN,
          font=("Courier", 11, "bold")).pack(side=LEFT, padx=20)
    Label(bar, textvariable=reward_var, bg="#1a1a2e", fg="#aa88ff",
          font=("Courier", 9)).pack(side=LEFT, padx=10)
    Label(bar, textvariable=mine_var, bg="#1a1a2e", fg=ORG,
          font=("Courier", 9)).pack(side=LEFT)

    # ── notebook ──────────────────────────────────────────────────────────────
    style = ttk.Style(); style.theme_use("default")
    style.configure("TNotebook",       background=BG, borderwidth=0)
    style.configure("TNotebook.Tab",   background="#1a1a2e", foreground=FG,
                    padding=[12, 4])
    style.map("TNotebook.Tab",         background=[("selected", ACC)])

    nb = ttk.Notebook(root)
    nb.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)

    def tab(label):
        f = Frame(nb, bg=BG); nb.add(f, text=f" {label} "); return f

    def stext(parent, **kw):
        return scrolledtext.ScrolledText(parent, font=("Courier", 8),
                                         bg="#070710", fg=FG, state=DISABLED,
                                         relief=FLAT, **kw)

    def btn(parent, text, cmd, color=ACC):
        return Button(parent, text=text, command=cmd, bg=color, fg="white",
                      relief=FLAT, padx=10, pady=5, cursor="hand2",
                      activebackground="#3366cc", activeforeground="white")

    def append(widget, msg):
        widget.config(state=NORMAL)
        widget.insert(END, msg + "\n")
        widget.see(END)
        widget.config(state=DISABLED)

    # ── Tab: Chain ────────────────────────────────────────────────────────────
    tc = tab("Chain")
    tc.rowconfigure(0, weight=1); tc.columnconfigure(0, weight=1)
    chain_box = stext(tc); chain_box.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
    btn(tc, "⟳ Refresh", lambda: refresh()).grid(row=1, column=0, pady=6)

    # ── Tab: Mine ─────────────────────────────────────────────────────────────
    tm = tab("Mine")
    tm.columnconfigure(0, weight=1); tm.rowconfigure(3, weight=1)
    Label(tm, text="Mine a block → earn the coinbase reward", bg=BG, fg="#888",
          font=("Courier", 9)).grid(row=0, column=0, pady=(16, 4))
    btn_row = Frame(tm, bg=BG); btn_row.grid(row=1, column=0, pady=8)
    mine_btn  = btn(btn_row, "⛏  Mine Block",  lambda: start_mine(),   "#336633")
    mine_btn.pack(side=LEFT, padx=6)
    _auto     = [False]   # mutable flag for persistent mining
    auto_btn  = btn(btn_row, "▶  Auto-mine ON", lambda: toggle_auto(), "#664400")
    auto_btn.pack(side=LEFT, padx=6)
    sched_var = StringVar(value="")
    Label(tm, textvariable=sched_var, bg=BG, fg="#aa88ff",
          font=("Courier", 8)).grid(row=2, column=0)
    mine_box = stext(tm); mine_box.grid(row=3, column=0, sticky="nsew", padx=10, pady=4)

    # ── Tab: Send ─────────────────────────────────────────────────────────────
    ts_tab = tab("Send")
    ts_tab.columnconfigure(1, weight=1); ts_tab.rowconfigure(4, weight=1)
    for row, lbl in [(0, "Recipient address"), (2, "Amount")]:
        Label(ts_tab, text=lbl, bg=BG, fg=FG, font=("Courier", 9)).grid(
            row=row, column=0, sticky=W, padx=16, pady=(12, 0))
    to_var  = StringVar()
    amt_var = StringVar()
    Entry(ts_tab, textvariable=to_var,  bg="#1a1a2e", fg="white",
          insertbackground="white", relief=FLAT, font=("Courier", 9)
          ).grid(row=1, column=0, columnspan=2, sticky="ew", padx=16)
    Entry(ts_tab, textvariable=amt_var, bg="#1a1a2e", fg="white",
          insertbackground="white", relief=FLAT, font=("Courier", 9), width=20
          ).grid(row=3, column=0, sticky=W, padx=16)
    btn(ts_tab, "Send →", do_send := lambda: _do_send(), "#336633").grid(
        row=3, column=1, sticky=W, padx=6)
    send_box = stext(ts_tab)
    send_box.grid(row=4, column=0, columnspan=2, sticky="nsew", padx=10, pady=6)

    # ── Tab: Wallet ───────────────────────────────────────────────────────────
    tw = tab("Wallet")
    tw.columnconfigure(1, weight=1)
    for r, (lbl, var_fn) in enumerate([
        ("Address",  lambda: wallet.address),
        ("Pub key",  lambda: wallet.pubkey),
        ("Balance",  lambda: str(chain.balance(wallet.address))),
        ("UTXOs",    lambda: str(len(chain.utxos_for(wallet.address)))),
    ]):
        Label(tw, text=lbl, bg=BG, fg="#888", font=("Courier", 9), width=10,
              anchor=E).grid(row=r, column=0, padx=(16, 4), pady=10, sticky=E)
        v = StringVar(value=var_fn())
        Label(tw, textvariable=v, bg=BG, fg=GRN, font=("Courier", 9),
              anchor=W, wraplength=700).grid(row=r, column=1, sticky=W)
        # capture var for refresh
        if lbl == "Address":  waddr_v = v
        if lbl == "Pub key":  wpub_v  = v
        if lbl == "Balance":  wbal_v  = v
        if lbl == "UTXOs":    wutxo_v = v

    def refresh_wallet():
        waddr_v.set(wallet.address)
        wpub_v.set(wallet.pubkey)
        wbal_v.set(str(chain.balance(wallet.address)))
        wutxo_v.set(str(len(chain.utxos_for(wallet.address))))

    # ── Tab: Peers ────────────────────────────────────────────────────────────
    tp = tab("Peers")
    tp.columnconfigure(0, weight=1); tp.rowconfigure(2, weight=1)
    peer_frame = Frame(tp, bg=BG); peer_frame.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
    Label(peer_frame, text="host:port", bg=BG, fg=FG,
          font=("Courier", 9)).pack(side=LEFT)
    peer_var = StringVar()
    Entry(peer_frame, textvariable=peer_var, bg="#1a1a2e", fg="white",
          insertbackground="white", relief=FLAT, font=("Courier", 9), width=26
          ).pack(side=LEFT, padx=8)
    btn(peer_frame, "Connect", lambda: _connect_peer()).pack(side=LEFT)
    peer_count = StringVar(value="peers: 0")
    Label(tp, textvariable=peer_count, bg=BG, fg="#888",
          font=("Courier", 8)).grid(row=1, column=0, sticky=W, padx=10)
    peer_box = stext(tp); peer_box.grid(row=2, column=0, sticky="nsew", padx=10, pady=4)

    # ── helpers ───────────────────────────────────────────────────────────────
    def toggle_auto():
        _auto[0] = not _auto[0]
        if _auto[0]:
            auto_btn.config(text="⏹  Auto-mine OFF", bg="#880000")
            append(mine_box, "▶ Persistent mining started")
            _auto_loop()
        else:
            auto_btn.config(text="▶  Auto-mine ON", bg="#664400")
            append(mine_box, "⏹ Persistent mining stopped")

    def _auto_loop():
        if not _auto[0]:
            return
        if not hasattr(_auto_loop, "_running") or not _auto_loop._running:
            _auto_loop._running = True
            start_mine(on_done=lambda: root.after(200, _auto_loop))
        _auto_loop._running = False

    def refresh():
        chain_box.config(state=NORMAL); chain_box.delete("1.0", END)
        for b in chain.blocks:
            r = block_reward(b.idx)
            chain_box.insert(END,
                f"#{b.idx:3d}  {b.hash[:24]}…  txs={len(b.txs)}  "
                f"nonce={b.nonce:,}  diff={b.diff}  reward={r}\n")
            for tx in b.txs:
                tag = "[CB]" if tx.coinbase else "[TX]"
                if tx.coinbase and b.idx == 0:
                    hl = getattr(tx, "headline", "")
                    if hl:
                        chain_box.insert(END, f"       [GENESIS] \"{hl}\"\n")
                for o in tx.outs:
                    chain_box.insert(END, f"       {tag}  {o.address[:18]}…  +{o.amount}\n")
        chain_box.config(state=DISABLED)
        bal_var.set(f"Balance: {chain.balance(wallet.address):.4f}")
        reward_var.set(f"next reward: {block_reward(chain.height)}")
        if chain.height < DIFF_BOOTSTRAP_N:
            sched_var.set(
                f"⚠ bootstrap diff=9  ·  {DIFF_BOOTSTRAP_N - chain.height} blocks remaining  ·  "
                f"era {chain.height // REWARD_INTERVAL}  ·  "
                f"next doubling in {REWARD_INTERVAL - chain.height % REWARD_INTERVAL} blocks"
            )
        else:
            sched_var.set(
                f"era {chain.height // REWARD_INTERVAL}  ·  "
                f"next doubling in {REWARD_INTERVAL - chain.height % REWARD_INTERVAL} blocks"
            )
        peer_count.set(f"peers: {len(p2p.peers)}")
        refresh_wallet()

    def start_mine(on_done=None):
        mine_btn.config(state=DISABLED)
        mine_var.set("⛏ mining…")
        def _work():
            def prog(n): root.after(0, lambda: mine_var.set(f"⛏ {n:,} hashes"))
            try:
                b = chain.mine_block(wallet.address, progress=prog)
                p2p.broadcast({"type": BK, "block": b.d()})
                root.after(0, lambda: append(mine_box,
                    f"✓ #{b.idx}  reward={block_reward(b.idx)}  "
                    f"nonce={b.nonce:,}  {b.hash[:18]}…"))
                root.after(0, refresh)
            except Exception as e:
                root.after(0, lambda: append(mine_box, f"✗ {e}"))
            finally:
                root.after(0, lambda: mine_btn.config(state=NORMAL))
                root.after(0, lambda: mine_var.set(""))
                if on_done:
                    root.after(0, on_done)
        threading.Thread(target=_work, daemon=True).start()

    def _do_send():
        to  = to_var.get().strip()
        try:    amt = float(amt_var.get().strip())
        except: append(send_box, "✗ invalid amount"); return
        if not to: append(send_box, "✗ no recipient"); return

        utxos = chain.utxos_for(wallet.address)
        collected, ins = 0.0, []
        for tid, idx, out in utxos:
            ins.append(TxIn(tid, idx, wallet.pubkey))
            collected += out["amount"]
            if collected >= amt: break

        if collected < amt:
            append(send_box, f"✗ insufficient funds ({collected:.4f} available)"); return

        outs  = [TxOut(amt, to)]
        change = round(collected - amt, 8)
        if change > 0:
            outs.append(TxOut(change, wallet.address))
        tx = Tx(ins, outs); tx.sign(wallet)
        if chain.submit(tx):
            p2p.broadcast({"type": TX, "tx": tx.d()})
            append(send_box, f"✓ sent {amt} → {to[:24]}…  tx={tx.tx_id[:16]}…")
            refresh()
        else:
            append(send_box, "✗ transaction rejected")

    def _connect_peer():
        raw = peer_var.get().strip()
        if ":" not in raw: append(peer_box, "format: host:port"); return
        host, port_s = raw.rsplit(":", 1)
        try:    p2p.connect(host, int(port_s))
        except Exception as e: append(peer_box, f"✗ {e}")

    # wire p2p events into peer_box
    _orig = p2p.on_event
    def _event(msg):
        _orig(msg)
        root.after(0, lambda: append(peer_box, msg))
        root.after(0, refresh)
    p2p.on_event = _event

    refresh()
    root.mainloop()


# ── entry ─────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="tinycoin")
    ap.add_argument("--port",   type=int, default=9000,       help="P2P listen port")
    ap.add_argument("--peer",   default="",                   help="bootstrap peer host:port")
    ap.add_argument("--wallet", default="wallet.pem",         help="wallet PEM file")
    ap.add_argument("--diff",   type=int, default=DIFF,       help="initial difficulty")
    args = ap.parse_args()

    wallet = Wallet(args.wallet)
    chain  = Chain(diff=args.diff)
    p2p    = P2P(chain, args.port)

    if args.peer:
        host, port_s = args.peer.rsplit(":", 1)
        p2p.connect(host, int(port_s))

    print(f"Wallet : {wallet.address}")
    print(f"P2P    : :{args.port}")
    launch_gui(chain, p2p, wallet)
