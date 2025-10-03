#!/usr/bin/env python

# Author: Artur Pinto (arturj.pinto@gmail.com)

import requests
import base64
import json
import argparse
import logging
import pandas as pd
import getpass
import warnings
import sys

#supress pandas warnings 
pd.set_option('mode.chained_assignment', None)
warnings.simplefilter(action='ignore', category=FutureWarning)

fmcip = '192.168.1.100'  #FMC IP address
logname = "GetFilteredRules.log"

#supress ssl warnings
requests.packages.urllib3.disable_warnings()


def ParseArg():
    ''' Get argument from stdin '''
    parser = argparse.ArgumentParser(description='Generate excel file of rules with IP')
    parser.add_argument('ClusterName', help='name of the FW cluster')
    parser.add_argument('IP', help='IP address to filter rules')
    parser.add_argument('FileOut', help='name of the generated *.xlsx excel file')
    args = parser.parse_args()
    
    if not args.FileOut.endswith('.xlsx'):
        print("File has to be an excel file, i.e. with extention .xlsx\n")
        sys.exit()
    
 
    return args.ClusterName, args.IP, args.FileOut


def SendAPIRequest(url_suffix,headers={},payload={},method='GET'):
    ''' Send API Request '''
    url = f'https://{fmcip}/api/{url_suffix}'
    session = requests.Session()
    session.trust_env = False
    session.verify = False
    
    try:
        response = session.request(method,url,headers=headers,data=payload)
        response.raise_for_status()
    except requests.exceptions.HTTPError as errh:
        print("HTTP Error:",errh)
        if response.status_code == 401:
            print("Autentication error, please check username and password\n")
        sys.exit()
    except requests.exceptions.ConnectionError as errc:
        print ("Error Connecting:",errc)
        sys.exit()
    except requests.exceptions.Timeout as errt:
        print ("Timeout Error:",errt)
        sys.exit()
    except requests.exceptions.RequestException as err:
        print ("OOps: Something Else",err)
        sys.exit()
        #raise SystemExit(err)    
    #if GET returns dict
    if method == 'GET':
        data = {'items':[]}
        response_json = response.json()
        data['items'].extend(response_json.get('items', []))
        #paginationn while next key exists
        while 'next' in response_json['paging'].keys():
            response = session.request(method,response_json['paging']['next'][0],headers=headers,data=payload)
            response_json = response.json()
            data['items'].extend(response_json.get('items', []))
        return data
    #else returns response object that contains header, required for token generation
    else:
        return response


def GetAuthToken():
    ''' Get authorization token '''
    url_suffix = 'fmc_platform/v1/auth/generatetoken'
    print('\n')
    try:
        username = input("Enter Username: ")
        password = getpass.getpass("Enter your password: ")
    except Exception as err:
        print('Error Occured : ', err)
    print('\n')
    userpass = username + ':' + password
    encoded_u = base64.b64encode(userpass.encode()).decode()
    headers = {
      'Accept': 'application/json',
      'Authorization': 'Basic ' + encoded_u
    }
    payload={}
    response = SendAPIRequest(url_suffix=url_suffix,headers=headers,payload=payload,method='POST')

    #print(response.raise_for_status())

    aToken = response.headers['X-auth-access-token']
    rToken = response.headers['X-auth-refresh-token']
    uUUID = response.headers['USER_UUID']
    dUUID = response.headers['DOMAIN_UUID']
    return aToken, rToken, uUUID, dUUID, username


def GetHaPairs(aToken,dUUID,Pname):
    ''' Get device HA pairs '''
    url_suffix = f'fmc_config/v1/domain/{dUUID}/devicehapairs/ftddevicehapairs?expanded=true'
    headers = {
      'Accept': 'application/json',
      'X-Auth-Access-Token': aToken,
    }

    response = SendAPIRequest(url_suffix=url_suffix,headers=headers,method='GET')
    #data = response.json()['items']
    data = response['items']

    ClusterId = 'none'
    DeviceName = 'none'
    DeviceId = 'none'
    for item in data:
        if item['name'] == Pname:
            ClusterId = item['id']
            #print(item['metadata']['primaryStatus']['currentStatus'])
            if item['metadata']['primaryStatus']['currentStatus'] == "Active":
                DeviceName = item['primary']['name']
                DeviceId = item['primary']['id']
            else:
                DeviceName = item['secondary']['name']
                DeviceId = item['secondary']['id']

    return ClusterId, DeviceName, DeviceId


def GetACPid(aToken,dUUID,ClusterId):
    ''' Get ACP id '''
    url_suffix = f'fmc_config/v1/domain/{dUUID}/assignment/policyassignments?expanded=true'
    headers = {
      'Accept': 'application/json',
      'X-Auth-Access-Token': aToken,
    }

    response = SendAPIRequest(url_suffix=url_suffix,headers=headers,method='GET')
    #data = response.json()['items']

    data = response['items']

    acpid = ''
    for item in data:
        if item['policy']['type'] == "AccessPolicy":
            for target in item['targets']:
                if target['id'] == ClusterId:
                    acpid = item['policy']['id']
    return acpid


def GetFilteredRules(aToken,dUUID,acpId,IP,FileOut,src_or_dest):
    ''' Get Filtered Rules by IP '''

    if src_or_dest == 'src':
        url_suffix = f'fmc_config/v1/domain/{dUUID}/policy/accesspolicies/{acpId}/accessrules?filter=sourceNetworks%3A{IP}&expanded=true'
    if src_or_dest == 'dest':
        url_suffix = f'fmc_config/v1/domain/{dUUID}/policy/accesspolicies/{acpId}/accessrules?filter=destinationNetworks%3A{IP}&expanded=true'

    headers = {
      'Accept': 'application/json',
      'X-Auth-Access-Token': aToken,
    }

    response = SendAPIRequest(url_suffix=url_suffix,headers=headers,method='GET')
    #not empty
    if "items" in response.keys():
        dict1 = response['items']
        return dict1
    else:
        return False


def GetRuleDetails(dUUID,result,IP,src_or_dest='src'):
    ''' Get IP details for object '''

    if src_or_dest == 'src':
        column_to_check = 'sourceNetworks'
    elif src_or_dest == 'dest':
        column_to_check = 'destinationNetworks'

    index_to_delete = []
    for index in range(len(result)):
        if 'literals' in result[index][column_to_check].keys():
            flag_to_delete = True
            for item in result[index][column_to_check]['literals']:
                if item['value'] == IP:
                    flag_to_delete = False
            if flag_to_delete:
                index_to_delete.append(index)
        elif 'objects' in result[index][column_to_check].keys():
            flag_to_delete = True
            for item in result[index][column_to_check]['objects']:
                if item['type'] == 'NetworkGroup':
                    if item['name'] == 'any':
                        index_to_delete.append(index)
                    #else:
                    #   url_suffix = f'fmc_config/v1/domain/{dUUID}/object/networkgroups?filter=nameOrValue%3A{item["name"]}&expanded=true'
                elif item['type'] == 'Network':
                    if item['name'] == 'any-ipv4':
                        index_to_delete.append(index)
    #delete elements list
    index_to_delete.sort()
    index_to_delete.reverse()
    if index_to_delete:
        for index in index_to_delete:
            del result[index]

    return result


def CleanData(df):
    ''' Clean Data Frame '''
    # delete dulpicated rows
    df = df.drop_duplicates(subset=['metadata'], keep='last')

    # delete columns
    df = df.drop('links', axis=1)
    df = df.drop('sendEventsToFMC', axis=1)
    df = df.drop('variableSet', axis=1)
    df = df.drop('destinationDynamicObjects', axis=1)
    df = df.drop('logBegin', axis=1)
    df = df.drop('logEnd', axis=1)
    df = df.drop('logFiles', axis=1)
    df = df.drop('sourceDynamicObjects', axis=1)
    df = df.drop('enableSyslog', axis=1)
    df = df.drop('id', axis=1)
    df = df.drop('vlanTags', axis=1)
    df = df.drop('type', axis=1)

    if 'commentHistoryList' in df:
        df = df.drop('commentHistoryList', axis=1)

    if 'destinationZones' in df:
        df = df.drop('destinationZones', axis=1)

    for index, row in df.iterrows():
        df['metadata'][index] = df['metadata'][index]['ruleIndex']
        #convert dic to string sourceNetwork Column
        if 'literals' in df['sourceNetworks'][index].keys():
            string = ''
            for item in df['sourceNetworks'][index]['literals']:
                string = str(item['value']) + ";" + string
            df['sourceNetworks'][index] = string
        elif 'objects' in df['sourceNetworks'][index].keys():
            string = ''
            for item in df['sourceNetworks'][index]['objects']:
                string = str(item['name']) + ";" + string
            df['sourceNetworks'][index] = string
        #convert dic to string destination Network Column
        if 'literals' in df['destinationNetworks'][index].keys():
            string = ''
            for item in df['destinationNetworks'][index]['literals']:
                string = str(item['value']) + ";" + string
            df['destinationNetworks'][index] = string
        elif 'objects' in df['destinationNetworks'][index].keys():
            string = ''
            for item in df['destinationNetworks'][index]['objects']:
                string = str(item['name']) + ";" + string
            df['destinationNetworks'][index] = string
        #convert dic to string destination Ports Column
        if 'destinationPorts' in df:
            if pd.isnull(df['destinationPorts'][index]):
                df['destinationPorts'][index] = 'any'
            else:
                string = ''
                if 'literals' in df['destinationPorts'][index].keys():
                    for item in df['destinationPorts'][index]['literals']:
                        if item['protocol'] == '6':
                            protocol = 'TCP'
                            if 'port' in item.keys():
                                string += protocol+"/"+str(item['port']) + ";"
                            else:
                                string += protocol+"/"+ 'any' + ";"
                        elif item['protocol'] == '17':
                            protocol = 'UDP'
                            if 'port' in item.keys():
                                string += protocol+"/"+str(item['port']) + ";"
                            else:
                                string += protocol+"/"+ 'any' + ";"
                        elif item['protocol'] == '1':
                            protocol = 'ICMP'
                            string += protocol+"/"+str(item['icmpType']) + ";"
                if 'objects' in df['destinationPorts'][index].keys():
                    for item in df['destinationPorts'][index]['objects']:
                        if item['type'] == 'ProtocolPortObject':
                            string += str(item['protocol']) + "/" + str(item['name']) + ";"
                        elif item['type'] == 'PortObjectGroup':
                            string += str(item['name']) + ";"
                df['destinationPorts'][index] = string
        #convert dic to string Source Zones Column
        if pd.isnull(df['sourceZones'][index]):
            df['sourceZones'][index] = 'any'
        else:
            string = ''
            for item in df['sourceZones'][index]['objects']:
                string = str(item['name']) + ";" + string
            df['sourceZones'][index] = string

    df.rename(columns={'metadata': 'rule_index'}, inplace=True)
    return df


def main():
    '''main'''

    # get stdin arguments
    ClusterName, IP, FileOut = ParseArg()

    logging.basicConfig(
        filename=logname,
        encoding="utf-8",
        filemode="a",
        format="{asctime}-{levelname}-{message}",
        style="{",
        datefmt="%Y-%m-%d %H:%M",
        level=logging.INFO
    )
    logging.info(f"################## BEGIN #########################")
    logging.info(f"Generate Excel File with ACP rules from cluster {ClusterName} that contain {IP}")

    logging.info(f"GET API auth token and dUUID for FMC {fmcip}")
    #get auth token and dUUID
    aToken, rToken, uUUID, dUUID, username = GetAuthToken()
    logging.info(f"using {username} to authenticate in FMC with IP {fmcip}")

    logging.info(f"GET Cluster id for device name {ClusterName}") 
    #GET cluster id and primary device name and ID
    ClusterId, DeviceName, DeviceId = GetHaPairs(aToken,dUUID,ClusterName)
    logging.info(f"Cluster id is {ClusterId}")

    logging.info(f"GET Access Control Policy id")
    #GET ACP id
    acpId = GetACPid(aToken,dUUID,ClusterId)
    logging.info(f"ACP id is {acpId}")

    logging.info(f"GET Filtered rules for {IP} in cluster {ClusterName}")
    #GET Filtered rules
    result_src = GetFilteredRules(aToken,dUUID,acpId,IP,FileOut,src_or_dest='src')
    result_src = GetRuleDetails(dUUID,result_src,IP,src_or_dest='src')

    result_dest = GetFilteredRules(aToken,dUUID,acpId,IP,FileOut,src_or_dest='dest')
    result_dest = GetRuleDetails(dUUID,result_dest,IP,src_or_dest='dest')

    result = result_src + result_dest

    if result:
        df = pd.DataFrame(data=result)
        logging.info(f"Generate file with results")
        df = CleanData(df)
        df.to_excel(FileOut)
        logging.info(f"Please cheeck file {FileOut} for results of rules with IP {IP}")
        print(f"Please cheeck file {FileOut} for results of rules with IP {IP}\n")
        logging.info(f"##################  END  #########################")
    else:
        logging.error(f"There aren´t any results for the IP {IP}")
        print(f"There aren´t any results for the IP {IP}\n")
        logging.info(f"##################  END  #########################")


if __name__ == '__main__':
    main()

