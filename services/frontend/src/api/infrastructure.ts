import { apiRequest } from './http'
export type Storage = {name?:string;path?:string;total_bytes:number|null;used_bytes:number|null;available_bytes:number|null;accessible?:boolean}
export type Resources = {
  measured_at:string;cpu_percent?:number|null;cpu_cores?:number|null;cpu_model?:string|null;cpu_sockets?:number|null;cpu_threads?:number|null
  cpu_capacity_mhz?:number|null;cpu_used_mhz?:number|null;cpu_limit_cores?:number|null
  memory_used_bytes?:number|null;memory_total_bytes?:number|null;memory_available_bytes?:number|null;memory_limit_bytes?:number|null
  disk_used_bytes?:number|null;disk_total_bytes?:number|null;disk_read_bps?:number|null;disk_write_bps?:number|null
  network_rx_bps?:number|null;network_tx_bps?:number|null;shared_network?:boolean
  uptime_seconds?:number|null;restarts?:number|null;hardware_sensors?:string
  filesystems?:Storage[];datastores?:Storage[]
}
export type InfrastructureComponent = {id:string;name:string;kind:string;addresses:string[];status:'healthy'|'unhealthy'|'unknown';detail:string;resources?:Resources}
export type InfrastructureHealth = {collected_at:string|null;server_time_utc:string;interval_seconds:number;running_containers:number|null;stale:boolean;components:InfrastructureComponent[]}
export const infrastructureKey=['dashboard','infrastructure'] as const
export const getInfrastructure=()=>apiRequest<InfrastructureHealth>('/api/v1/dashboard/infrastructure')
