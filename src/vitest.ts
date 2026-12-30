import { expect } from 'vitest';
import { mcpConformanceMatchers, type McpConformanceCustomMatchers } from './matchers.js';

expect.extend(mcpConformanceMatchers);

declare module 'vitest' {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any, @typescript-eslint/no-empty-object-type
  interface Assertion<T = any> extends McpConformanceCustomMatchers<T> {}
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  interface AsymmetricMatchersContaining extends McpConformanceCustomMatchers {}
}

export { mcpConformanceMatchers, type McpConformanceCustomMatchers };
