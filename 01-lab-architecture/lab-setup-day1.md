# Laboratorio de Ciberseguridad Aislado (Purple Team)

## 1. Arquitectura y Segmentación de Red
- **Hipervisor:** VirtualBox (Host: 16 GB RAM).
- **Red interna aislada (`lab-aislado`):** Subred `10.10.10.0/24` sin puerta de enlace para impedir fugas hacia la red doméstica.
- **Control de salida a internet:** Adaptador 2 (`NAT`) desconectado por defecto; habilitado únicamente para aprovisionamiento controlado.

| Activo | IP (`lab-aislado`) | Recursos | Rol |
| :--- | :--- | :--- | :--- |
| Kali Linux | `10.10.10.10/24` | 4 GB RAM / 2 vCPU | Estación atacante |
| Ubuntu Server | `10.10.10.20/24` | 2 GB RAM / 2 vCPU | Servidor objetivo / Docker / Logs |

````
┌──(kali㉿linux)-[~]
└─$ ip -br a
lo               UNKNOWN        127.0.0.1/8 ::1/128 
eth0             UP             10.10.10.10/24 fe80::f66f:20ab:b1c3:2bfd/64 
eth1
````
````
server@server:~$ ip -br a
lo               UNKNOWN        127.0.0.1/8 ::1/128 
enp0s3           UP             10.10.10.20/24 fe80::a00:27ff:fef2:e8cc/64 
enp0s8           DOWN           fe80::a00:27ff:fe74:5ef2/64 
docker0          UP             172.17.0.1/16 fe80::d865:14ff:fedb:3dff/64 
veth495b935@if2  UP             fe80::3cfa:97ff:fe68:f30a/64 
````
## 2. Despliegue Seguro de Servicios Vulnerables
- **Aplicación:** DVWA ejecutada en contenedor Docker aislado.
  ```bash
  server@server:~\$ docker ps
  CONTAINER ID   IMAGE                  COMMAND      CREATED        STATUS        PORTS                      NAMES
  b1b5af441520   vulnerables/web-dvwa   "/main.sh"   45 hours ago   Up 25 hours   10.10.10.20:8080->80/tcp   dvwa
  ```
 
- **Controles aplicados:**
  - Publicación restringida exclusivamente a la interfaz interna (`10.10.10.20:8080`).
  - Validación de socket mediante `ss -tulpn`.
  ````
  server@server:~$ ss -tulpn | grep 8080
  tcp   LISTEN 0      4096     10.10.10.20:8080       0.0.0.0:*
  ````
  - Administración remota cifrada vía SSH (TCP 22) y respaldo con snapshots en frío (`Base-Red-Lista`).
