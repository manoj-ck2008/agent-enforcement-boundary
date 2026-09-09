FROM node:24-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev 2>/dev/null || npm install --omit=dev
COPY dist ./dist
COPY examples ./examples
RUN adduser -D boundary && chown -R boundary /app
USER boundary
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD node ./dist/cli/cli.js doctor || exit 1
ENTRYPOINT ["node", "./dist/cli/cli.js"]
CMD ["doctor"]
