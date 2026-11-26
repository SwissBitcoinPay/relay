# Node 24 runs the TypeScript sources directly (type stripping, stable since 24.12): no build step.
# Node's version is .nvmrc's: change them together.
FROM node:24.21.0-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force && mkdir -p /data && chown node:node /data
COPY src ./src
USER node
EXPOSE 8080
CMD ["node", "src/server.ts"]
