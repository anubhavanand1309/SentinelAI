"""Downloads the CIC-IDS2017 flow table (about 370 MB) via the nids-datasets package.
Run from the SentinelAI folder:  py download_data.py
Creates CIC-IDS2017/Network-Flows/CICIDS_Flow.parquet"""
from nids_datasets import Dataset

data = Dataset(dataset="CIC-IDS2017", subset=["Network-Flows"], files=[18])
data.download()
