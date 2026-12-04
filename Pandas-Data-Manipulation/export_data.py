import pandas as pd
import os

# Load the original dataset
data = pd.read_csv("data/indian_population.csv")

# Remove duplicate rows and missing values
cleaned = data.drop_duplicates().dropna()

# Export to CSV
cleaned.to_csv("data/cleaned_population.csv", index=False)

# Export to Parquet
cleaned.to_parquet("data/cleaned_population.parquet", index=False)

# Compare file sizes
csv_size = os.path.getsize("data/cleaned_population.csv")
parquet_size = os.path.getsize("data/cleaned_population.parquet")

print("CSV file size:", csv_size, "bytes")
print("Parquet file size:", parquet_size, "bytes")

print("\nExport completed successfully!")
