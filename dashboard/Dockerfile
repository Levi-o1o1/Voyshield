FROM node:20-alpine

WORKDIR /app

COPY package.json /app/package.json
EXPOSE 3000

CMD ["node", "-e", "const http=require('http');http.createServer((_,res)=>{res.writeHead(200,{'Content-Type':'text/html'});res.end('<h1>Voyshield Dashboard (Phase 6 UI)</h1>');}).listen(3000,'0.0.0.0');"]
