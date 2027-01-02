import { expect } from 'vitest';
import { mcpConformanceMatchers, type McpConformanceCustomMatchers } from './matchers.js';

expect.extend(mcpConformanceMatchers);

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Chai {
    // eslint-disable-next-line @typescript-eslint/no-empty-object-type
    interface Assertion extends McpConformanceCustomMatchers<void> {}
  }
}

declare module 'vitest' {
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  interface AsymmetricMatchersContaining extends McpConformanceCustomMatchers<void> {}
}

export { mcpConformanceMatchers, type McpConformanceCustomMatchers };
