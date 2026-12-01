FROM node:24-alpine AS builder
WORKDIR /app
COPY package*.json tsconfig.json index.ts ./
COPY core ./core
COPY adapters ./adapters
COPY sdk/typescript ./sdk/typescript
COPY cli ./cli
COPY examples ./examples
COPY benchmark ./benchmark
COPY conformance ./conformance
COPY tests ./tests
RUN npm ci && npm run build

FROM node:24-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY --from=builder /app/dist ./dist
COPY examples ./examples
RUN adduser -D boundary && chown -R boundary /app
USER boundary
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD node ./dist/cli/cli.js doctor || exit 1
ENTRYPOINT ["node", "./dist/cli/cli.js"]
CMD ["doctor"]
