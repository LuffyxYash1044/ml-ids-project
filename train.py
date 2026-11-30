import os
import joblib
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from imblearn.over_sampling import SMOTE

def main():
    print("=== Step 1: Loading NSL-KDD Dataset ===")
    columns = [
        'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
        'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
        'num_compromised', 'root_shell', 'su_attempted', 'num_root',
        'num_file_creations', 'num_shells', 'num_access_files', 'num_outbound_cmds',
        'is_host_login', 'is_guest_login', 'count', 'srv_count', 'serror_rate',
        'srv_serror_rate', 'rerror_rate', 'srv_rerror_rate', 'same_srv_rate',
        'diff_srv_rate', 'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
        'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
        'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate',
        'dst_host_rerror_rate', 'dst_host_srv_rerror_rate', 'attack_type', 'difficulty_level'
    ]

    train_path = os.path.join("data", "KDDTrain+.txt")
    test_path = os.path.join("data", "KDDTest+.txt")

    train_df = pd.read_csv(train_path, header=None, names=columns).drop(columns=['difficulty_level'])
    test_df = pd.read_csv(test_path, header=None, names=columns).drop(columns=['difficulty_level'])

    print(f"Train samples: {train_df.shape[0]}, Features: {train_df.shape[1]}")
    print(f"Test samples:  {test_df.shape[0]}, Features: {test_df.shape[1]}")

    print("\n=== Step 2: Attack Classification & Target Mapping ===")
    dos_attacks = ['apache2', 'back', 'land', 'neptune', 'mailbomb', 'pod', 'processtable', 'smurf', 'teardrop', 'udpstorm']
    probe_attacks = ['ipsweep', 'mscan', 'nmap', 'portsweep', 'saint', 'satan']
    u2r_attacks = ['buffer_overflow', 'loadmodule', 'perl', 'ps', 'rootkit', 'sqlattack', 'xterm']
    r2l_attacks = ['ftp_write', 'guess_passwd', 'httptunnel', 'imap', 'multihop', 'named', 'phf', 'sendmail', 'snmpgetattack', 'snmpguess', 'spy', 'warezclient', 'warezmaster', 'xlock', 'xsnoop']

    def map_attack_class(attack):
        if attack == 'normal':
            return 'normal'
        elif attack in dos_attacks:
            return 'dos'
        elif attack in probe_attacks:
            return 'probe'
        elif attack in u2r_attacks:
            return 'u2r'
        elif attack in r2l_attacks:
            return 'r2l'
        return 'unknown'

    train_df['attack_class'] = train_df['attack_type'].apply(map_attack_class)
    test_df['attack_class'] = test_df['attack_type'].apply(map_attack_class)

    train_df['is_attack'] = train_df['attack_type'].apply(lambda x: 0 if x == 'normal' else 1)
    test_df['is_attack'] = test_df['attack_type'].apply(lambda x: 0 if x == 'normal' else 1)

    train_df = train_df.drop(columns=['attack_type'])
    test_df = test_df.drop(columns=['attack_type'])

    y_train_binary = train_df['is_attack']
    y_test_binary = test_df['is_attack']

    X_train = train_df.drop(columns=['attack_class', 'is_attack'])
    X_test = test_df.drop(columns=['attack_class', 'is_attack'])

    print("\n=== Step 3: Preprocessing Pipeline ===")
    categorical_cols = ['protocol_type', 'service', 'flag']
    numeric_cols = [col for col in X_train.columns if col not in categorical_cols]

    preprocessor = ColumnTransformer(
        transformers=[
            ('num', StandardScaler(), numeric_cols),
            ('cat', OneHotEncoder(handle_unknown='ignore'), categorical_cols)
        ]
    )

    X_train_processed = preprocessor.fit_transform(X_train)
    X_test_processed = preprocessor.transform(X_test)
    print(f"Processed feature matrix shape: {X_train_processed.shape}")

    print("\n=== Step 4: Stratified 80/20 Train/Validation Split ===")
    X_train_split, X_val_split, y_train_split, y_val_split = train_test_split(
        X_train_processed,
        y_train_binary,
        test_size=0.20,
        stratify=y_train_binary,
        random_state=42
    )

    print("\n=== Step 5: Applying SMOTE to Training Split ===")
    smote = SMOTE(random_state=42)
    X_train_smote, y_train_smote = smote.fit_resample(X_train_split, y_train_split)
    print(f"Resampled training counts:\n{y_train_smote.value_counts()}")

    print("\n=== Step 6: Training Random Forest (100 estimators, max_depth=20) ===")
    rf_model_smote = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        random_state=42,
        n_jobs=-1
    )
    rf_model_smote.fit(X_train_smote, y_train_smote)

    print("\n=== Step 7: Validation Evaluation ===")
    y_val_pred = rf_model_smote.predict(X_val_split)
    print(f"Validation Accuracy: {accuracy_score(y_val_split, y_val_pred) * 100:.2f}%")
    print(classification_report(y_val_split, y_val_pred, target_names=['Normal', 'Attack']))

    print("\n=== Step 8: Unseen KDDTest+ Evaluation ===")
    y_test_pred = rf_model_smote.predict(X_test_processed)
    print(f"Test Accuracy: {accuracy_score(y_test_binary, y_test_pred) * 100:.2f}%")
    print(classification_report(y_test_binary, y_test_pred, target_names=['Normal', 'Attack']))
    print("Confusion Matrix:\n", confusion_matrix(y_test_binary, y_test_pred))

    print("\n=== Step 9: Bundling & Serializing Pipeline ===")
    final_pipeline = Pipeline(steps=[
        ('preprocessor', preprocessor),
        ('classifier', rf_model_smote)
    ])

    os.makedirs("models", exist_ok=True)
    export_path = os.path.join("models", "random_forest_pipeline.joblib")
    joblib.dump(final_pipeline, export_path)
    print(f"Successfully exported pipeline to: {export_path}")

if __name__ == "__main__":
    main()

