/*
 * Sonde HTTP minimale pour images distroless (pas de shell, pas de curl).
 * Usage : healthcheck <port> <chemin>  -> code 0 si la réponse est « HTTP/1.x 200 ».
 * Compilée statiquement : aucune dépendance, aucune capacité d'exécution arbitraire.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

int main(int argc, char **argv) {
  int port = argc > 1 ? atoi(argv[1]) : 8080;
  const char *path = argc > 2 ? argv[2] : "/healthz";
  if (port <= 0 || port > 65535 || strlen(path) > 200 || path[0] != '/') return 2;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return 1;
  struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
  struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((unsigned short)port)};
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0) return 1;
  char req[256];
  int n = snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: localhost\r\n\r\n", path);
  if (write(fd, req, (size_t)n) != n) return 1;
  char buf[32] = {0};
  ssize_t r = read(fd, buf, sizeof buf - 1);
  close(fd);
  return (r >= 12 && strncmp(buf, "HTTP/1.", 7) == 0 && strncmp(buf + 9, "200", 3) == 0) ? 0 : 1;
}
