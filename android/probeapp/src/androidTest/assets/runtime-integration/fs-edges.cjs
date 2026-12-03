'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = fs.mkdtempSync('/runtime-integration-fs-');
const sizes = [0, 1, 15, 4095, 4096, 4097, 65535, 65536, 65537, 1048577];
let fdReuses = 0;
(async () => {
  try {
    for (const size of sizes) {
      const file = path.join(root, 'size-' + size);
      const expected = Buffer.alloc(size);
      for (let i = 0; i < size; i++) expected[i] = (i * 29 + size) & 255;
      fs.writeFileSync(file, expected);
      const fd = fs.openSync(file, 'r+');
      try {
        for (const st of [fs.statSync(file), fs.lstatSync(file), fs.fstatSync(fd)]) {
          assert(st.isFile()); assert.equal(st.size, size); assert(Number.isFinite(st.mtimeMs));
        }
        assert.equal(fs.fstatSync(fd, {bigint: true}).size, BigInt(size));
        const actual = Buffer.alloc(size);
        let at = 0;
        while (at < size) {
          const count = fs.readSync(fd, actual, at, Math.min(7013, size - at), at);
          assert(count > 0); at += count;
        }
        assert(actual.equals(expected));
        assert.equal(fs.readSync(fd, Buffer.alloc(1), 0, 1, size), 0);
        fs.ftruncateSync(fd, size + 17);
        assert.equal(fs.fstatSync(fd).size, size + 17);
        const tail = Buffer.alloc(17, 255);
        assert.equal(fs.readSync(fd, tail, 0, 17, size), 17);
        assert(tail.equals(Buffer.alloc(17)));
        fs.renameSync(file, file + '.renamed');
        fs.unlinkSync(file + '.renamed');
        assert.equal(fs.fstatSync(fd).size, size + 17);
        const marker = Buffer.from([31, 47, 83]);
        assert.equal(fs.writeSync(fd, marker, 0, marker.length, 0), marker.length);
        const readback = Buffer.alloc(3);
        assert.equal(fs.readSync(fd, readback, 0, 3, 0), 3);
        assert(readback.equals(marker));
      } finally { fs.closeSync(fd); }
      assert.throws(() => fs.fstatSync(fd), {code: 'EBADF'});
      assert.throws(() => fs.closeSync(fd), {code: 'EBADF'});
    }
    const persistent = path.join(root, 'persistent');
    fs.writeFileSync(persistent, 'persistent-marker');
    const hold = fs.openSync(persistent, 'r');
    try {
      for (let round = 0; round < 128; round++) {
        const file = path.join(root, 'same-name');
        const marker = 'round-' + round;
        fs.writeFileSync(file, marker);
        const oldFd = fs.openSync(file, 'r');
        assert.equal(fs.fstatSync(oldFd).size, marker.length);
        fs.closeSync(oldFd);
        assert.throws(() => fs.fstatSync(oldFd), {code: 'EBADF'});
        const newFd = fs.openSync(file, 'r');
        if (oldFd === newFd) fdReuses++;
        try { assert.equal(fs.readFileSync(newFd, 'utf8'), marker); }
        finally { fs.closeSync(newFd); }
        const buffer = Buffer.alloc(17);
        assert.equal(fs.readSync(hold, buffer, 0, 17, 0), 17);
        assert.equal(buffer.toString(), 'persistent-marker');
        fs.unlinkSync(file);
      }
    } finally { fs.closeSync(hold); }
    assert(fdReuses > 0);
    fs.symlinkSync('persistent', path.join(root, 'link'));
    assert(fs.lstatSync(path.join(root, 'link')).isSymbolicLink());
    assert.equal(fs.statSync(path.join(root, 'link')).size, 17);
    assert.equal(fs.readFileSync(path.join(root, 'link'), 'utf8'), 'persistent-marker');
    await Promise.all(Array.from({length: 32}, async (_, n) => {
      const file = path.join(root, 'async-' + n);
      const handle = await fs.promises.open(file, 'w+');
      try {
        await handle.writeFile('async-' + n);
        assert.equal((await handle.stat()).size, ('async-' + n).length);
      } finally { await handle.close(); }
      assert.equal(await fs.promises.readFile(file, 'utf8'), 'async-' + n);
    }));
    const entries = fs.readdirSync(root, {withFileTypes: true});
    assert.equal(entries.length, 34);
    assert.equal(entries.filter(e => e.isFile()).length, 33);
  } finally { fs.rmSync(root, {recursive: true, force: true}); }
  assert(!fs.existsSync(root));
  console.log(JSON.stringify({fixture:'runtime-integration-fs-edges',ok:true,sizes:sizes.length,fdRounds:128,fdReuses,asyncFiles:32,removed:true}));
})().catch(error => { console.error(error.stack); process.exitCode = 1; });
