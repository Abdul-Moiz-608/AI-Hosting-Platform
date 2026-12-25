# Docker image for the AI Deployment Doctor.
# The Doctor communicates with FastAPI over the Compose network and never
# executes deployment commands itself.
FROM node:22-alpine

WORKDIR /doctor

COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

COPY tsconfig.json ./
COPY src ./src
RUN npm run build

ENV NODE_ENV=production \
    DOCTOR_HOST=0.0.0.0 \
    DOCTOR_PORT=8010

EXPOSE 8010

USER node

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:8010/health').then(r => { if (!r.ok) process.exit(1) }).catch(() => process.exit(1))"

CMD ["node", "dist/src/index.js"]
