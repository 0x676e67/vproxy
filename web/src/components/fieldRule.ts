/** Adapt a shared input check to Ant Design's async form validator. */
export function fieldRule(valid: (value: unknown) => boolean, message: string) {
  return {
    async validator(_rule: unknown, value: unknown) {
      if (!valid(value)) throw new Error(message);
    },
  };
}
