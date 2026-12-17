import pyarrow.parquet as pq

path = r"CIC-IDS2017\Network-Flows\CICIDS_Flow.parquet"  # fix if dir shows a different path
pf = pq.ParquetFile(path)

print("rows:", pf.metadata.num_rows)
print("row groups:", pf.metadata.num_row_groups)
print(pf.schema_arrow)