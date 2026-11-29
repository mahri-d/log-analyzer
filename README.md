# log-analyzer
# AuthGuard

Hybrid rule-based and machine-learning detection of brute-force and
credential-based attacks in authentication logs.

## Setup

    pip3 install -r requirements.txt
    cp .env.example .env   # fill in your MySQL credentials
    mysql -uroot -p -e "CREATE DATABASE IF NOT EXISTS authguard;"

## Usage

    python3 -m authguard.cli generate
    python3 -m authguard.cli analyze data/auth.log
    python3 -m authguard.cli report data/auth.log --labels data/labels.json
    python3 -m authguard.cli history --ip <ip>

## Tests

    python3 -m pytest tests/ -v