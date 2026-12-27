import type {
  ContainerLogs,
  DockerContainer,
  DockerData,
  DockerEngineInfo,
  DockerImage,
  DockerNetwork,
  DockerUsage,
  DockerVolume,
  ImagePullProgress,
  InstalledAppPort,
} from '../../shared/types';

export interface ContainerHealthcheck {
  test: string[];
  intervalMs: number;
  timeoutMs: number;
  startPeriodMs?: number;
  retries: number;
}

export interface ContainerSpec {
  name: string;
  image: string;
  env: Record<string, string>;
  ports: InstalledAppPort[];
  volumes: { name: string; mountPath: string }[];
  labels: Record<string, string>;
  /** Optional OCI command/entrypoint overrides, used only by admin-authored Compose stacks. */
  command?: string[];
  entrypoint?: string[];
  /** Attach to these engine networks; app installs default to `vantage-apps`. */
  networks?: string[];
  restartPolicy?: 'no' | 'always' | 'unless-stopped' | 'on-failure';
  healthcheck?: ContainerHealthcheck;
}

export interface ImagePullResult {
  reference: string;
  imageId: string | null;
  tags: string[];
  sizeBytes: number | null;
}

export interface DockerSnapshot {
  engine: DockerEngineInfo;
  containers: DockerContainer[];
  images: DockerImage[];
  networks: DockerNetwork[];
  volumes: DockerVolume[];
}

export interface NetworkSpec {
  name: string;
  subnet?: string;
  gateway?: string;
  internal: boolean;
}

/**
 * Docker Engine boundary. The demo backend is an in-process simulator; the live backend talks to a local Docker Engine.
 * Backends never accept arbitrary host paths, privileged mode or host networking from the application catalog.
 */
export interface DockerBackend {
  readonly simulated: boolean;
  snapshot(): Promise<DockerSnapshot>;
  logs(reference: string, tail: number): Promise<ContainerLogs>;
  createAndStart(spec: ContainerSpec): Promise<DockerContainer>;
  /** Pull an image without creating a container. The callback receives coalesced engine progress events. */
  pullImage(reference: string, onProgress?: (progress: ImagePullProgress) => void): Promise<ImagePullResult>;
  start(reference: string): Promise<DockerContainer>;
  stop(reference: string): Promise<DockerContainer>;
  restart(reference: string): Promise<DockerContainer>;
  removeContainer(reference: string, removeVolumes: boolean): Promise<{ id: string; name: string }>;
  removeImage(reference: string): Promise<{ id: string; tags: string[] }>;
  pruneImages(): Promise<{ removed: number; reclaimedBytes: number }>;
  createNetwork(spec: NetworkSpec): Promise<DockerNetwork>;
  removeNetwork(reference: string): Promise<{ id: string; name: string }>;
  createVolume(name: string): Promise<DockerVolume>;
  removeVolume(name: string): Promise<{ name: string }>;
}

export function computeDockerUsage(snapshot: Pick<DockerSnapshot, 'engine' | 'containers' | 'images' | 'volumes'>): DockerUsage {
  const imagesBytes = snapshot.images.reduce((sum, image) => sum + image.sizeBytes, 0);
  const volumesSizeKnown = snapshot.engine.available && snapshot.volumes.every((volume) => volume.sizeBytes !== null);
  const containersWritableKnown = snapshot.engine.available && snapshot.containers.every((container) => container.writableBytes !== null);
  const volumesBytes = snapshot.volumes.reduce((sum, volume) => sum + (volume.sizeBytes ?? 0), 0);
  const containersWritableBytes = snapshot.containers.reduce((sum, container) => sum + (container.writableBytes ?? 0), 0);
  return {
    imagesBytes,
    volumesBytes,
    containersWritableBytes,
    totalBytes: imagesBytes + volumesBytes + containersWritableBytes,
    reclaimableImagesBytes: snapshot.images.filter((image) => image.containers === 0).reduce((sum, image) => sum + image.sizeBytes, 0),
    reclaimableVolumesBytes: snapshot.volumes.filter((volume) => !volume.inUse).reduce((sum, volume) => sum + (volume.sizeBytes ?? 0), 0),
    volumesSizeKnown,
    containersWritableKnown,
  };
}

export function toDockerData(mode: DockerData['mode'], snapshot: DockerSnapshot): DockerData {
  return {
    mode,
    engine: snapshot.engine,
    containers: snapshot.containers,
    images: snapshot.images,
    networks: snapshot.networks,
    volumes: snapshot.volumes,
    usage: computeDockerUsage(snapshot),
  };
}
