# Security Log Analyzer and Automated Alert System

A Python-based educational prototype that reads structured CSV security
events, applies four transparent detection rules, displays alerts in a
Streamlit dashboard, stores alert records in SQLite, and supports
CSV/JSON exports.

## Group

-   Reham Khalid --- S2024105063
-   Fatima Imtiaz --- S2024105066
-   Mubashra Javed --- S2024105059

**Course:** Cyber Security\
**Instructor:** Zeeshan Akram

## Features

-   CSV log ingestion using a predefined schema.
-   Timestamp parsing and basic field normalization.
-   Detection of repeated failed logins.
-   Detection of successful login after repeated failures.
-   Detection of privileged-account activity.
-   Detection of unusually high event volume from a source IP.
-   Alert severity, evidence, and explanatory reason.
-   SQLite persistence.
-   Streamlit dashboard with metrics, tables, and charts.
-   CSV and JSON alert exports.

## Project structure

``` text
Security_Log_Analyzer/
├── data/
│   └── security_logs.csv
├── log_analyzer.py
├── app.py
├── database.py
└── requirements.txt
```

The application may also generate local output files such as
`alerts.csv`, `alerts.json`, `malformed_records.json`, and the SQLite
database file.

## Requirements

-   Python 3
-   pandas
-   Streamlit

Install the dependencies from the project directory:

``` powershell
py -m pip install pandas streamlit
```

If a valid `requirements.txt` is maintained, install with:

``` powershell
py -m pip install -r requirements.txt
```

## Run the application

Open a terminal in the `Security_Log_Analyzer` project folder and run:

``` powershell
py -m streamlit run app.py
```

Streamlit will display a local URL, normally:

``` text
http://localhost:8501
```

Open that address in a browser. Keep the terminal running while using
the dashboard, then select **Run Security Analysis**.

## Input CSV schema

The supplied dataset uses these required column headings:

``` csv
timestamp,source,event_type,username,source_ip,message
```

Use synthetic logs or logs that you are authorized to analyze. Keep the
column names consistent with the parser.

## Detection rules

  -----------------------------------------------------------------------
  Rule                    Purpose                 Demonstration severity
  ----------------------- ----------------------- -----------------------
  R1 --- Repeated Failed  Identifies repeated     High
  Logins                  failed authentication   
                          attempts for an account 
                          and source IP within a  
                          configured time window. 

  R2 --- Successful Login Identifies a successful Critical
  After Failures          login after repeated    
                          failures for the same   
                          account and source IP.  

  R3 --- Privileged       Flags selected account  High
  Account Activity        or privilege-related    
                          event types.            

  R4 --- Unusual Activity Flags a high number of  Medium
  Volume                  events from one source  
                          IP within a short       
                          interval.               
  -----------------------------------------------------------------------

The rules and thresholds are simple demonstration heuristics. An alert
is an indicator for review, not proof of malicious activity.

## Demonstration results

The supplied synthetic dataset was shown in the dashboard with:

-   20 total events
-   5 alerts in the displayed analysis run
-   0 malformed records
-   4 High/Critical alerts

The five displayed alerts comprised one R1 alert, one R2 alert, two R3
alerts, and one R4 alert.

**Database note:** the database screenshot showed 20 stored alert rows
because repeated analysis runs append records. This cumulative database
count is not the same as the five alerts generated in the displayed run.

## Output and evidence

The dashboard provides alert tables, severity and rule-distribution
charts, event records, database records, and export controls. Depending
on the application configuration, generated files include:

-   `alerts.csv`
-   `alerts.json`
-   `malformed_records.json`
-   SQLite database file

## Limitations

-   The current prototype uses a predefined CSV schema and local input
    path.
-   Detection thresholds are basic and may need tuning for other
    environments.
-   The dataset is small and synthetic.
-   Privileged events are flagged by type; the tool does not verify
    whether the action was authorized.
-   The volume rule can flag legitimate high-volume activity.
-   Repeated runs can append duplicate alert records to SQLite.
-   Precision, recall, F1-score, false-positive rate, and large-scale
    performance were not measured because a labelled benchmark dataset
    and performance test were not provided.
-   The tool is an educational prototype, not a production SIEM or
    automated response platform.

## Responsible use

Use only synthetic data or logs for which you have explicit
authorization. Real security logs may contain personal or sensitive
information. Protect the files, restrict access, and follow applicable
organizational policies and laws.

## Team and academic details

**Course:** Cyber Security\
**Instructor:** Zeeshan Akram\
**Group:** Reham Khalid (S2024105063), Fatima Imtiaz (S2024105066),
Mubashra Javed (S2024105059)
