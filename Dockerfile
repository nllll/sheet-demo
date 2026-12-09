FROM node:20-slim
WORKDIR /app
COPY package*.json ./
RUN npm install --registry=https://registry.npmmirror.com 2>/dev/null || npm install
COPY . .
ENV PORT=8080
EXPOSE 8080
CMD ["node","server.js"]
