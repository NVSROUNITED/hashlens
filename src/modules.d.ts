declare module "crypto-api/src/hasher/*.mjs" {
  export default class {
    constructor(options?: { length?: number });
    update(binary: string): void;
    finalize(): string;
  }
}
