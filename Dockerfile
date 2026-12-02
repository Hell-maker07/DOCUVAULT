FROM node:20-slim

WORKDIR /app

ENV NODE_ENV=production

COPY package*.json ./
RUN npm ci --omit=dev

COPY src ./src
COPY public ./public
COPY db ./db
COPY scripts ./scripts

RUN chown -R node:node /app
USER node

EXPOSE 3000

CMD ["node", "src/server.js"]
