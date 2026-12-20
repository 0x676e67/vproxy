/** Journal scopes use ifAvailable. Registry writes wait in order and may time out. */
export function createTestLocks(): Pick<LockManager, "request"> {
  const queues = new Map<string, PromiseWithResolvers<void>[]>();

  async function request<T>(
    name: string,
    ...args: [LockGrantedCallback<T>] | [LockOptions, LockGrantedCallback<T>]
  ): Promise<T> {
    const [options, callback]: [LockOptions, LockGrantedCallback<T>] =
      args.length === 2 ? args : [{}, args[0]];
    const { signal } = options;
    signal?.throwIfAborted();
    const queue = queues.get(name) ?? [];
    if (options.ifAvailable && queue.length) return callback(null);

    const turn = Promise.withResolvers<void>();
    queues.set(name, queue);
    if (queue.push(turn) === 1) turn.resolve();
    const abort = () => turn.reject(signal?.reason);
    signal?.addEventListener("abort", abort);
    try {
      await turn.promise;
      // The owner holds its position until the callback settles.
      return await callback({ name, mode: "exclusive" });
    } finally {
      signal?.removeEventListener("abort", abort);
      const position = queue.indexOf(turn);
      queue.splice(position, 1);
      if (position === 0) queue[0]?.resolve();
      if (!queue.length) queues.delete(name);
    }
  }

  return { request };
}

// Journal snapshots enumerate own keys. Keep methods on the prototype.
const storagePrototype: Storage = {
  get length() {
    return Object.keys(this).length;
  },
  clear() {
    for (const key of Object.keys(this)) this.removeItem(key);
  },
  getItem(key) {
    return this[key] ?? null;
  },
  key(index) {
    return Object.keys(this)[index] ?? null;
  },
  removeItem(key) {
    delete this[key];
  },
  setItem(key, value) {
    this[key] = value;
  },
};

export function createTestStorage(): Storage {
  return Object.create(storagePrototype);
}
