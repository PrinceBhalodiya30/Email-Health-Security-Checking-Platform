export const PUBLIC_SCAN_QUEUE_PORT = Symbol('PUBLIC_SCAN_QUEUE_PORT');

export interface EnqueuePublicScanInput {
  scanId: string;
  normalizedDomain: string;
  correlationId: string;
  requestedAt: string;
}

export interface PublicScanQueuePort {
  enqueueScan(input: EnqueuePublicScanInput): Promise<void>;
}
