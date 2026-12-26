import type {
  ContainerLogs,
  DockerContainer,
  DockerData,
  DockerEngineInfo,
  DockerImage,
  DockerNetwork,
  DockerVolume,
  InstalledAppPort,
} from '../../shared/types';

export interface ContainerSpec {
  name: string;
  image: string;
  env: Record<string, string>;
  ports: InstalledAppPort[];
  volumes: { name: string; mountPath: string }[];
  labels: Record<string, string>;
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

export function toDockerData(mode: DockerData['mode'], snapshot: DockerSnapshot): DockerData {
  return {
    mode,
    engine: snapshot.engine,
    containers: snapshot.containers,
    images: snapshot.images,
    networks: snapshot.networks,
    volumes: snapshot.volumes,
  };
}
