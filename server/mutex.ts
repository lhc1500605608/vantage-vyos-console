/** FIFO in-process async mutex. Critical sections must not call back into the same mutex. */
export class AsyncMutex {
  private tail: Promise<void> = Promise.resolve();

  async exclusive<T>(fn: () => Promise<T> | T): Promise<T> {
    const previous = this.tail;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.tail = previous.then(() => gate);
    await previous;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}
