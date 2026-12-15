# Alert collector + operator CLI. Built from the repo root (see docker-compose.yml) so common/ is in the context:
# server.py does sys.path.insert(0,"/app") then `import common.alert`, so common/ must sit beside c2/ under /app.
# Pure Python stdlib: potctl no longer signs tasks or builds ELFs, so no gcc/openssl toolchain is needed here.
FROM python:3.12-slim
COPY c2 /app/c2
COPY common /app/common
RUN printf '#!/bin/sh\nexec python3 -I /app/c2/potctl.py "$@"\n' > /usr/local/bin/potctl && chmod +x /usr/local/bin/potctl /app/c2/entrypoint.sh
ENV ARTEXPOT_STATE=/state
ENTRYPOINT ["/app/c2/entrypoint.sh"]
