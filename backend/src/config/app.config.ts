export interface AppConfig {
  nodeEnv: string;
  apiPort: number;
  corsOrigins: string[];
}

export function parseCorsOrigins(rawOrigins?: string): string[] {
  if (!rawOrigins) {
    return [];
  }

  return rawOrigins
    .split(',')
    .map((origin) => origin.trim())
    .filter((origin) => origin.length > 0);
}
