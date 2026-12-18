FROM node:20-alpine

WORKDIR /app
COPY index.html ./index.html

EXPOSE 3000

CMD ["npx", "-y", "serve", "-s", ".", "-l", "3000"]
