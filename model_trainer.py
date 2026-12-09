import sys
import os
import pandas as pd
from sklearn.ensemble import IsolationForest
import pickle

# Add the project root directory to the Python path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from config import PREPROCESSED_DATA_FILE, MODEL_FILE

def train_model():
    print(f"Loading preprocessed data from {PREPROCESSED_DATA_FILE}...")
    try:
        # Load the preprocessed data
        data = pd.read_csv(PREPROCESSED_DATA_FILE)
        
        # Check the columns in the data
        print("Columns in preprocessed data:", data.columns)
        
        # data_preprocessor.py already writes time_delta as float seconds. The previous
        # pd.to_timedelta(...) call read those floats as whole NANOSECONDS, so every gap
        # under one second became 0 during training, while anomaly_detector.py scores
        # the raw seconds (train/serve skew).
        data['time_delta'] = pd.to_numeric(data['time_delta'], errors='coerce').fillna(0)
        
        # Prepare features (using 'packet_length' and 'time_delta' for anomaly detection)
        features = data[['packet_length', 'time_delta']]
        
        # Initialize and train the model
        model = IsolationForest(contamination=0.1)  # Adjust contamination as needed
        model.fit(features)
        
        # Save the trained model
        os.makedirs(os.path.dirname(MODEL_FILE), exist_ok=True)
        with open(MODEL_FILE, 'wb') as model_file:
            pickle.dump(model, model_file)
        
        print(f"Model trained and saved to {MODEL_FILE}.")
    except FileNotFoundError:
        print(f"Error: {PREPROCESSED_DATA_FILE} not found.")
    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == "__main__":
    train_model()
