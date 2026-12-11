// DEF0CANARY7Q
const child = spawn(py, ['-m', 'idp'], { env: { ...process.env, X: '1' } });
const ready = await readReady(child);
await fetch(ready.url, { method: 'POST' });
