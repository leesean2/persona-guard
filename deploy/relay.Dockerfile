# DMZ relays for the Solid Cloud deployment (infra/). Standard-library Python only, no packages.
#   rdap-relay : docker run -e PORT=8081 <image> python -u /relay/onprem-rdap-relay.py
#   alert-relay: docker run -e PORT=8082 -e SLACK_URL=... <image> python -u /relay/onprem-relay.py
# Shipping the scripts in an image keeps the edge VM's user_data small (CloudStack caps it at 32 KB).
FROM python:3.12-alpine
RUN adduser -S -u 10001 relay
COPY scripts/onprem-rdap-relay.py scripts/onprem-relay.py /relay/
USER relay
CMD ["python", "-u", "/relay/onprem-rdap-relay.py"]
