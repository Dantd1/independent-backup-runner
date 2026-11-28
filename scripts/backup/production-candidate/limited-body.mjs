const check = (ok, code) => {
  if (!ok) throw Object.assign(Error(code), { safeCode: code });
};
export async function limitedBody(message, limit, timeoutMs = 15000) {
  const reader = message.body?.getReader();
  check(reader, "bounded_body_required");
  let total = 0;
  const chunks = [];
  let timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(
      () =>
        reject(
          Object.assign(Error("bounded_body_deadline"), {
            safeCode: "bounded_body_deadline",
          }),
        ),
      timeoutMs,
    );
  });
  try {
    while (true) {
      const { done, value } = await Promise.race([reader.read(), deadline]);
      if (done) break;
      total += value.byteLength;
      check(total <= limit, "bounded_body_limit");
      chunks.push(value);
    }
    const bytes = new Uint8Array(total);
    let at = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, at);
      at += chunk.length;
    }
    return bytes;
  } finally {
    clearTimeout(timer);
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
