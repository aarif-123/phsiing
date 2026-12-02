import pandas as pd
from pathlib import Path

# Load the dataset
df = pd.read_csv('C:/Users/Mohmmed Aarif/Downloads/agentiSirProject/training/newEdudataset/eduphish_dataset.csv')

print(f"Original shape: {df.shape}")
print(f"Columns: {df.columns.tolist()}")
print(f"Label distribution:\n{df['label'].value_counts()}")

# Add group_id column for grouped splitting
# We'll use a hash of the text as group_id to ensure similar texts stay together
# Or we can use a simple approach - assign each row a unique group initially
# For phishing detection, we can group by similar content patterns

# Simple approach: use first 100 chars hash as group_id
df['group_id'] = df['text'].str[:100].apply(lambda x: hash(str(x)) % 10000)

# Alternative: if we want temporal grouping, we'd need a timestamp column
# For now, let's create a simple group_id based on text similarity buckets

# Save prepared dataset
output_path = Path('C:/Users/Mohmmed Aarif/Downloads/agentiSirProject/training/newEdudataset/eduphish_prepared.csv')
df.to_csv(output_path, index=False)
print(f"\nPrepared dataset saved to: {output_path}")
print(f"Shape: {df.shape}")
print(f"Columns: {df.columns.tolist()}")
print(f"Unique groups: {df['group_id'].nunique()}")