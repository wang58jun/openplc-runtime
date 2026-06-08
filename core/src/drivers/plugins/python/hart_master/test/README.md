Processing flow of the field device (HART-IP Server): 
1) Initialize the network (physical layer initialization; TCP/IP stack initialization; static/dynamic acquisition of IP address);
2) Create multi udp and/or tcp sockets (server mode), waiting for client connection;
3) Receive the socket message from the client, determine if it is a HART-IP message;
4) Confirm the client's request for the establishment of the HART-IP session, complete the establishment of the session (for versions V2 and above, also start the TLS/DTLS handshake service);
5) Continuously listen for the client, receive HART-IP requests -> commands or service execution -> send HART-IP responses;
6) Upon receiving the client's request to close the HART-IP session or the Keep-alive timeout, close the session with the client, release the associated socket resources, and leave them for the connection of a new HART-IP client.

FCG official sample:
https://github.com/FieldCommGroup/hipserver

Others:
https://github.com/wang58jun/hip_MINI