export type Status = 'VERIFIED' | 'SIGNED' | 'UNSEALED' | 'INVALID' | 'EXPIRED' | 'NO_KEY' | 'UNAVAILABLE' | 'NOT_A_URL';
export interface Result {
  status: Status; url: string; host: string; signer: string; brand: string; label: string;
  expires: number | null; keySource: string; seal: '' | 'qs1' | 'qs2'; postQuantum: boolean;
  warnings: string[]; headline: string; spoken: string; safeToOpen: boolean;
}
export interface ResolverOptions {
  local?: Record<string, Record<string, string>>;
  manifests?: Record<string, Record<string, unknown>>;
  useNetwork?: boolean; doh?: string; fetchImpl?: typeof fetch;
}
export class Resolver { constructor(opts?: ResolverOptions); }
export function verify(text: string, opts?: { resolver?: Resolver; brands?: Record<string, { name: string }>; now?: number }): Promise<Result>;
export function parse(text: string): { base: string; seals: Array<Record<string, unknown>> };
export function canonical(url: string): string;
