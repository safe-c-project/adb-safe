// A stand-in for adbd, for end-to-end tests on one machine: speaks enough of the adb protocol for
// connect, shell, push, pull, ls, forward and reverse. Files live in a map. Prints its port.
import { listen, type Socket } from "bun";

const CNXN = 0x4e584e43, OPEN = 0x4e45504f, OKAY = 0x59414b4f, CLSE = 0x45534c43, WRTE = 0x45545257;
const u32 = (b: Buffer, o: number) => b.readUInt32LE(o);
const MAX = 256 * 1024;
const files = new Map<string, Buffer>([["/data/hello.txt", Buffer.from("hello from the device\n")]]);

class Stream {
  input = Buffer.alloc(0);
  outgoing: Buffer[] = [];
  busy = false;
  closing = false;
  recvPath = "";
  recvData: Buffer[] = [];
  constructor(public dev: Device, public local: number, public remote: number, public name: string) {}
  write(b: Buffer) {
    for (let i = 0; i < b.length; i += 65536) this.outgoing.push(b.subarray(i, i + 65536));
    this.pump();
  }
  close() { this.closing = true; this.pump(); }
  pump() {
    if (this.busy) return;
    const next = this.outgoing.shift();
    if (next) { this.busy = true; this.dev.send(WRTE, this.local, this.remote, next); }
    else if (this.closing) { this.dev.send(CLSE, this.local, this.remote); this.dev.streams.delete(this.local); }
  }
  shellPacket(id: number, data: Buffer) {
    const h = Buffer.alloc(5); h[0] = id; h.writeUInt32LE(data.length, 1);
    this.write(Buffer.concat([h, data]));
  }
  start() {
    const v2 = this.name.startsWith("shell,v2");
    if (this.name.startsWith("shell")) {
      const cmd = this.name.slice(this.name.indexOf(":") + 1);
      if (cmd.startsWith("cat")) return;
      const big = cmd.match(/^big (\d+)$/);
      const out = big ? Buffer.alloc(Number(big[1]), "0123456789abcde\n") : Buffer.from(`ran: ${cmd}\n`);
      if (v2) {
        for (let i = 0; i < out.length; i += 30000) this.shellPacket(1, out.subarray(i, i + 30000));
        this.shellPacket(2, Buffer.from("to stderr\n"));
        this.shellPacket(3, Buffer.from([cmd.startsWith("fail") ? 7 : 0]));
      } else this.write(out);
      this.close();
    } else if (this.name.startsWith("tcp:")) {
      // Echo service for `adb forward`.
    }
  }
  syncReply(id: string, ...words: number[]) {
    const b = Buffer.alloc(4 + 4 * words.length); b.write(id, "latin1");
    words.forEach((w, i) => b.writeUInt32LE(w, 4 + 4 * i));
    return b;
  }
  feed(data: Buffer) {
    if (this.name.startsWith("tcp:")) { this.write(Buffer.from(data)); return; }
    if (!this.name.startsWith("sync:")) return;
    this.input = Buffer.concat([this.input, data]);
    while (this.input.length >= 8) {
      const id = this.input.toString("latin1", 0, 4), len = u32(this.input, 4);
      if (id === "DONE") {
        files.set(this.recvPath, Buffer.concat(this.recvData)); this.recvData = [];
        this.input = this.input.subarray(8); this.write(this.syncReply("OKAY", 0)); continue;
      }
      if (this.input.length < 8 + len) return;
      const arg = this.input.subarray(8, 8 + len); this.input = this.input.subarray(8 + len);
      const path = arg.toString();
      if (id === "QUIT") this.close();
      else if (id === "STAT") {
        const f = files.get(path), dir = path === "/data" || path === "/data/";
        this.write(this.syncReply("STAT", f ? 0o100644 : dir ? 0o40755 : 0, f?.length ?? 0, f || dir ? 1700000000 : 0));
      } else if (id === "LIST") {
        for (const [p, f] of files) {
          const name = Buffer.from(p.slice(p.lastIndexOf("/") + 1));
          this.write(Buffer.concat([this.syncReply("DENT", 0o100644, f.length, 1700000000, name.length), name]));
        }
        this.write(this.syncReply("DONE", 0, 0, 0, 0));
      } else if (id === "RECV") {
        const f = files.get(path);
        if (!f) { const m = Buffer.from("No such file"); this.write(Buffer.concat([this.syncReply("FAIL", m.length), m])); continue; }
        for (let i = 0; i < f.length; i += 65536) { const c = f.subarray(i, i + 65536); this.write(Buffer.concat([this.syncReply("DATA", c.length), c])); }
        this.write(this.syncReply("DONE", 0));
      } else if (id === "SEND") this.recvPath = path.slice(0, path.lastIndexOf(","));
      else if (id === "DATA") this.recvData.push(Buffer.from(arg));
    }
  }
}

class Device {
  buf = Buffer.alloc(0);
  out: Buffer = Buffer.alloc(0);
  streams = new Map<number, Stream>();
  next = 1;
  constructor(public sock: Socket<Device>) {}
  send(cmd: number, a: number, b: number, data = Buffer.alloc(0)) {
    const h = Buffer.alloc(24);
    [cmd, a, b, data.length, 0, (cmd ^ 0xffffffff) >>> 0].forEach((w, i) => h.writeUInt32LE(w, 4 * i));
    this.out = Buffer.concat([this.out, h, data]); this.flush();
  }
  flush() { const n = this.sock.write(this.out); if (n > 0) this.out = this.out.subarray(n); }
  feed(d: Buffer) {
    this.buf = Buffer.concat([this.buf, d]);
    while (this.buf.length >= 24 && this.buf.length >= 24 + u32(this.buf, 12)) {
      const [cmd, a, b, len] = [0, 4, 8, 12].map((o) => u32(this.buf, o));
      const data = Buffer.from(this.buf.subarray(24, 24 + len)); this.buf = this.buf.subarray(24 + len);
      if (cmd === CNXN) this.send(CNXN, 0x01000001, MAX, Buffer.from("device::ro.product.name=fake;ro.product.model=Fake;ro.product.device=fake;features=shell_v2,cmd"));
      else if (cmd === OPEN) {
        const s = new Stream(this, this.next++, a, data.toString().replace(/\0$/, ""));
        this.streams.set(s.local, s); this.send(OKAY, s.local, a); s.start();
      } else if (cmd === WRTE) { const s = this.streams.get(b); if (s) { this.send(OKAY, b, a); s.feed(data); } }
      else if (cmd === OKAY) { const s = this.streams.get(b); if (s) { s.busy = false; s.pump(); } }
      else if (cmd === CLSE) this.streams.delete(b);
    }
  }
}

const server = listen<Device>({
  hostname: "127.0.0.1", port: 0,
  socket: {
    open(s) { s.data = new Device(s); },
    data(s, d) { s.data.feed(d); },
    drain(s) { s.data.flush(); },
  },
});
console.log(server.port);
