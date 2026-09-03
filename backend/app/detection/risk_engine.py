def classify(score):
    if score >= 81: return 'CRITICAL'
    if score >= 61: return 'HIGH RISK'
    if score >= 41: return 'SUSPICIOUS'
    if score >= 21: return 'LOW RISK'
    return 'LIKELY SAFE'
