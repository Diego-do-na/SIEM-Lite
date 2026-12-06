# Report renderer: Lambda container image with TeX Live. Built by CodeBuild for linux/arm64 (backend/infra/codebuild.tf).
# Build context = the zip made by Terraform: this folder at the root and the shared package in shared/

# Stage 1: the Lambda runtime interface client has a C++ part that needs a compiler. Only its result is kept
FROM public.ecr.aws/docker/library/python:3.12-slim-bookworm AS builder
RUN apt-get update \
    && apt-get install -y --no-install-recommends g++ make cmake unzip libcurl4-openssl-dev autoconf automake libtool \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir --target /pylib awslambdaric boto3

# Stage 2: the image that runs
FROM public.ecr.aws/docker/library/python:3.12-slim-bookworm

# Only the packages the template uses: the base and recommended sets (geometry, xcolor, booktabs, tabularx, hyperref,
# fancyhdr), Latin Modern fonts and their font collection. texlive-latex-extra is left out on purpose (several hundred MB)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        texlive-latex-base texlive-latex-recommended texlive-fonts-recommended lmodern libcurl4 \
    && rm -rf /var/lib/apt/lists/* /usr/share/doc /usr/share/man

COPY --from=builder /pylib /pylib
ENV PYTHONPATH=/pylib

WORKDIR /var/task
COPY handler.py ./
COPY template ./template
COPY shared ./shared

ENTRYPOINT ["python", "-m", "awslambdaric"]
CMD ["handler.lambda_handler"]
