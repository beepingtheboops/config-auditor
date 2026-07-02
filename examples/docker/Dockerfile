FROM ubuntu:latest
# DOK002 (unpinned) + DOK001 (no USER)

ENV API_TOKEN=sk_live_1234567890   # DOK003

RUN apt-get update && apt-get install -y curl   # DOK006
RUN curl -sSL https://get.example.com | sh      # DOK005
ADD ./app /opt/app                              # DOK004

CMD ["/opt/app/run"]
