@load base/protocols/conn

module Conn;

export {
		function set_conn_log_data_hack(c: connection)
			{
				Conn::set_conn(c, T);
			}
}
module Conn_Label;

export {
	redef enum Log::ID += { LOG };
    # enum transport_proto { tcp, udp, icmp, any };
	    
	type Data: record{
        label: string &log &default="none";
        
		ts: string &log;
		uid: string &log;
		id: conn_id &log;
		protocol: string &log;
		service:	string &log ;
		duration:	interval &log;
		orig_bytes:	count &log;
		resp_bytes: count &log;
		conn_state:	string &log;
		local_orig:	bool &log;
		local_resp: bool &log;
		missed_bytes: count &log;
		history:	string &log;
		orig_pkts:	count &log;
		orig_ip_bytes:	count &log;
		resp_pkts:	 count &log;
		resp_ip_bytes:	count &log;
		tunnel_parents:	set[string] &log;
        
		orig_bytes_mean: double &log;
		resp_bytes_mean: double &log;

		orig_bytes_std: double &log;
		resp_bytes_std: double &log;
		
		orig_bytes_mean_nocero: double &log;
		resp_bytes_mean_nocero: double &log;

		orig_bytes_std_nocero: double &log;
		resp_bytes_std_nocero: double &log;

		orig_bytes_min: count &log;
		resp_bytes_min: count &log;

		orig_bytes_max: count &log;
		resp_bytes_max: count &log;

		orig_pkts_nocero: count &log;
		resp_pkts_nocero: count &log;
		
		orig_pkts_cero: count &log;
		resp_pkts_cero: count &log;
		
		time_mean: double &log;
		time_std: double &log;

		time_min: interval &log;
		time_max: interval &log;

		orig_time_mean: double &log;
		orig_time_std: double &log;

		orig_time_min: interval &log;
		orig_time_max: interval &log;
		
		resp_time_mean: double &log;
		resp_time_std: double &log;

		resp_time_min: interval &log;
		resp_time_max: interval &log;

    };

	type rules: record{
        rule_id: string;
        label: string;
        proto: string &default="any";
        service: string &default="any";
        ip_src: addr &default=0.0.0.0;
        port_src: count &default=0;
        ip_dst: addr &default=0.0.0.0;
        port_dst: count &default=0;
        state: string &default="any";
        history: string &default="any";
        min_duration: interval &default=0sec;
        max_duration: interval &default=3600hr;
        min_orig_bytes: count  &default=0;
        max_orig_bytes: count &default=1099511627776;
        min_resp_bytes: count &default=0;
        max_resp_bytes: count &default=1099511627776;
        min_orig_pkts: count &default=0;
        max_orig_pkts: count &default=1099511627776;
        min_resp_pkts: count &default=0;
        max_resp_pkts: count &default=1099511627776;		
        min_orig_ip_bytes: count  &default=0;
        max_orig_ip_bytes: count &default=1099511627776;
        min_resp_ip_bytes: count &default=0;
        max_resp_ip_bytes: count &default=1099511627776;
	};
		
	global wardrobe_rules: table [string] of rules= table();
	
    type Val: record { 
        line: string; 
    };

    
	global rule_entry: event(description: Input::EventDescription,
                     tpe: Input::Event, data: Val);

     
	type almacen: record{
		duration: interval;
		orig_bytes: vector of count;
		resp_bytes: vector of count;
		last_orig_pkts: count;
		last_resp_pkts: count;
		last_orig: count;
		last_resp: count;
		nocero_orig: count;
		nocero_resp: count;
		initime: time;
		last_dur: interval;
		orig_last_dur: interval;
		resp_last_dur: interval;
		dur_interval: vector of interval;
		orig_dur_interval: vector of interval;
		resp_dur_interval: vector of interval;
	};
	
	global wardrobe: table [conn_id] of almacen= table();                
    
}


event rule_entry(description: Input::EventDescription, tpe: Input::Event, data: Val) {

    #print "Hola" ;
    #print data$line ;
    
    local parts = split_string(data$line, / /);

    #print |parts|;

    
    local r: rules;

    r$rule_id = parts[0];
    r$label = parts[1];
    r$proto = parts[2];
    r$service = parts[3];

    #print parts[6];
    #print parts[5];
    
    if (parts[6] == "->"){
        if (parts[4] != "any"){
            r$ip_src = to_addr(parts[4]);
        }
        if (parts[5] != "any"){
            r$port_src = to_count(parts[5]);
        }
        if (parts[7] != "any"){
            r$ip_dst = to_addr(parts[7]);
        }
        if (parts[8] != "any"){
            r$port_dst = to_count(parts[8]);
        }
    }
    else if (parts[6] == "<-"){
        
        if (parts[7] != "any"){
            r$ip_src = to_addr(parts[7]);
        }
        if (parts[8] != "any"){
            r$port_src = to_count(parts[8]);
        }
        if (parts[4] != "any"){
            r$ip_dst = to_addr(parts[4]);
        }
        if (parts[5] != "any"){
            r$port_dst = to_count(parts[5]);
        }
    }
    #else if (parts[6] == "<>"){
        # Regla doble -> PROBLEMA DE MAS FUTURO
    #}


    #print r;

    if ( |parts| > 9 ) {
        #print "Message";
        local message = split_string(parts[9], /;/);
        #print message;
        
        for (i in message){
            #print message[i];
            if (message[i] == "no_bytes") {
                r$min_orig_bytes = 0;
                r$max_orig_bytes = 0;
                r$min_resp_bytes = 0;
                r$max_resp_bytes = 0;

            }
            else if (message[i] == "no_orig_bytes") {
                r$min_orig_bytes = 0;
                r$max_orig_bytes = 0;
            }
            else if (message[i] == "no_resp_bytes") {
                r$min_resp_bytes = 0;
                r$max_resp_bytes = 0;
            }
            
            else if (message[i] == "no_pkts") {
                r$min_orig_pkts = 0;
                r$max_orig_pkts = 0;
                r$min_resp_pkts = 0;
                r$max_resp_pkts = 0;
            }
            else if (message[i] == "no_orig_pkts") {
                r$min_orig_pkts = 0;
                r$max_orig_pkts = 0;
            }
            else if (message[i] == "no_resp_pkts") {
                r$min_resp_pkts = 0;
                r$max_resp_pkts = 0;
            }

            else if ("min_orig_bytes" in message[i]){
                local min_orig_bytes = split_string(message[i], /min_orig_bytes:/);
                r$min_orig_bytes = to_count(min_orig_bytes[1]);
            }
            else if ("max_orig_bytes" in message[i]){
                local max_orig_bytes = split_string(message[i], /max_orig_bytes:/);
                r$max_orig_bytes = to_count(max_orig_bytes[1]);
            }
            else if ("min_resp_bytes" in message[i]){
                local min_resp_bytes = split_string(message[i], /min_resp_bytes:/);
                r$min_resp_bytes = to_count(min_resp_bytes[1]);
            }
            else if ("max_resp_bytes" in message[i]){
                local max_resp_bytes = split_string(message[i], /max_resp_bytes:/);
                r$max_resp_bytes = to_count(max_resp_bytes[1]);
            }
            else if ("min_orig_pkts" in message[i]){
                local min_orig_pkts = split_string(message[i], /min_orig_pkts:/);
                r$min_orig_pkts = to_count(min_orig_pkts[1]);
            }
            else if ("max_orig_pkts" in message[i]){
                local max_orig_pkts = split_string(message[i], /max_orig_pkts:/);
                r$max_orig_pkts = to_count(max_orig_pkts[1]);
            }
            else if ("min_resp_pkts" in message[i]){
                local min_resp_pkts = split_string(message[i], /min_resp_pkts:/);
                r$min_resp_pkts = to_count(min_resp_pkts[1]);
            }
            else if ("max_resp_pkts" in message[i]){
                local max_resp_pkts = split_string(message[i], /max_resp_pkts:/);
                r$max_resp_pkts = to_count(max_resp_pkts[1]);
            }


            else if ("min_orig_ip_bytes" in message[i]){
                local min_orig_ip_bytes = split_string(message[i], /min_orig_ip_bytes:/);
                r$min_orig_ip_bytes = to_count(min_orig_ip_bytes[1]);
            }
            else if ("max_orig_ip_bytes" in message[i]){
                local max_orig_ip_bytes = split_string(message[i], /max_orig_ip_bytes:/);
                r$max_orig_ip_bytes = to_count(max_orig_ip_bytes[1]);
            }
            else if ("min_resp_ip_bytes" in message[i]){
                local min_resp_ip_bytes = split_string(message[i], /min_resp_ip_bytes:/);
                r$min_resp_ip_bytes = to_count(min_resp_ip_bytes[1]);
            }
            else if ("max_resp_ip_bytes" in message[i]){
                local max_resp_ip_bytes = split_string(message[i], /max_resp_ip_bytes:/);
                r$max_resp_ip_bytes = to_count(max_resp_ip_bytes[1]);
            }
            
            else if ("state" in message[i]){
                local state = split_string(message[i], /state:/);
                r$state = state[1];
            }
            else if ("history" in message[i]){
                local history = split_string(message[i], /history:/);
                r$history = history[1];
            }
            
            else if ("min_duration" in message[i]){
                local min_duration = split_string(message[i], /min_duration:/);
                #print min_duration;
                r$min_duration = double_to_interval(to_double(min_duration[1]));
            }
            else if ("max_duration" in message[i]){
                local max_duration = split_string(message[i], /max_duration:/);
                r$max_duration = double_to_interval(to_double(max_duration[1]));
            }
            
        }
    }
    
    wardrobe_rules[r$rule_id] = r;

    #print r$rule_id;
    #print wardrobe_rules[r$rule_id];
}

event zeek_init() {
    
    #print "Inicio";
    Log::create_stream(LOG, [$columns=Data, $path="conn_labeled_stadistics"]);
    #print(Input::READER_RAW);

    Input::add_event([$source="/path_to/rules.txt", $name="denylist", $fields=Val, $ev=rule_entry, $reader=Input::READER_RAW]);
}

event new_packet(c: connection, p: pkt_hdr){

		Conn::set_conn_log_data_hack(c);
		
		if(c$id in wardrobe){
				if(c$conn?$duration){
					wardrobe[c$conn$id]$duration=c$conn$duration;
					wardrobe[c$conn$id]$dur_interval+=(c$conn$duration-wardrobe[c$conn$id]$last_dur);
					wardrobe[c$conn$id]$last_dur=c$conn$duration;
				
					if(c$conn$orig_pkts>wardrobe[c$conn$id]$last_orig_pkts && c$conn$orig_bytes>=wardrobe[c$conn$id]$last_orig){
						local resta_orig_bytes=c$conn$orig_bytes-wardrobe[c$conn$id]$last_orig;
						wardrobe[c$conn$id]$orig_bytes+=resta_orig_bytes;
					
						if ( resta_orig_bytes > 0 ){
							wardrobe[c$id]$nocero_orig=wardrobe[c$conn$id]$nocero_orig+1;
						}

						wardrobe[c$conn$id]$last_orig=c$conn$orig_bytes;
						wardrobe[c$conn$id]$last_orig_pkts=c$conn$orig_pkts;
						wardrobe[c$conn$id]$orig_dur_interval+=(c$conn$duration-wardrobe[c$conn$id]$orig_last_dur);
						wardrobe[c$conn$id]$orig_last_dur=c$conn$duration;
					}
					
					if(c$conn$resp_pkts>wardrobe[c$conn$id]$last_resp_pkts && c$conn$resp_bytes>=wardrobe[c$conn$id]$last_resp){
						local resta_resp_bytes=c$conn$resp_bytes-wardrobe[c$conn$id]$last_resp;
						wardrobe[c$conn$id]$resp_bytes+=resta_resp_bytes;
					
						if ( resta_resp_bytes > 0 ){
							wardrobe[c$id]$nocero_resp=wardrobe[c$conn$id]$nocero_resp+1;
						}		
						wardrobe[c$conn$id]$last_resp=c$conn$resp_bytes;
						wardrobe[c$conn$id]$last_resp_pkts=c$conn$resp_pkts;
						wardrobe[c$conn$id]$resp_dur_interval+=(c$conn$duration-wardrobe[c$conn$id]$resp_last_dur);
						wardrobe[c$conn$id]$resp_last_dur=c$conn$duration;
					}
				}
			}
		else{
			local datos: Conn_Label::almacen ;
	
			if(c$conn?$duration){
				datos$duration=c$conn$duration;
				datos$initime=(c$conn$ts+c$conn$duration);
				datos$dur_interval=[c$conn$duration];
				datos$last_dur=c$conn$duration;
				
				if(c$conn$orig_pkts>0){
					datos$last_orig_pkts=c$conn$orig_pkts;
					datos$orig_last_dur=c$conn$duration;
					datos$orig_dur_interval=[c$conn$duration];
					if(c$conn?$orig_bytes){
						datos$orig_bytes=[c$conn$orig_bytes];
						datos$last_orig=c$conn$orig_bytes;
						datos$nocero_orig=1;
					}
					else{
						datos$orig_bytes=[0];
						datos$last_orig=0;
						datos$nocero_orig=0;
					}						
				}
				else{
					datos$last_orig=0;
					datos$last_orig_pkts=0;
					datos$nocero_orig=0;
					datos$orig_last_dur=c$conn$duration;
				}

				if(c$conn$resp_pkts>0){
					datos$last_resp_pkts=c$conn$resp_pkts;
					datos$resp_last_dur=c$conn$duration;
					datos$resp_dur_interval=[c$conn$duration];

					if(c$conn?$resp_bytes){
						datos$resp_bytes=[c$conn$resp_bytes];
						datos$last_resp=c$conn$resp_bytes;
						datos$nocero_resp=1;
					}
					else{
						datos$resp_bytes=[0];	
						datos$last_resp=0;
						datos$nocero_resp=0;
					}
				}
				else{
					datos$last_resp=0;
					datos$last_resp_pkts=0;
					datos$nocero_resp=0;
					datos$resp_last_dur=c$conn$duration;
				}
			}

			else{
				datos$duration=0secs;
				datos$initime=c$conn$ts;
				datos$dur_interval=[0secs];
				datos$last_dur=0secs;
				datos$orig_last_dur=0secs;
				datos$resp_last_dur=0secs;
				datos$last_resp_pkts=0;
				datos$last_resp=0;
				datos$nocero_resp=0;
				datos$last_orig_pkts=0;
				datos$last_orig=0;
				datos$nocero_orig=0;
			}
						
			wardrobe[c$conn$id]=datos;

		}
		
}

event Conn::log_conn(c: Conn::Info) {
    local rec: Conn_Label::Data;    

    rec$ts=strftime("%Y-%m-%d %H:%M:%S",c$ts);
    
    rec$uid=c$uid;
	rec$id=c$id;
    rec$protocol=cat(c$proto);
    
    if (c?$service){
        rec$service=c$service;
    }
    if (c?$duration){
        rec$duration=c$duration;
    }
    if(c?$orig_bytes){
        rec$orig_bytes=c$orig_bytes;
    }
    if(c?$resp_bytes){
        rec$resp_bytes=c$resp_bytes;
    }
    if (c?$conn_state){
        rec$conn_state=c$conn_state;
    }
    if (c?$local_orig){
        rec$local_orig=c$local_orig;
    }
    if (c?$local_resp){
        rec$local_resp=c$local_resp;
    }
    if (c?$missed_bytes){
        rec$missed_bytes=c$missed_bytes;
    }
    if (c?$history){
        rec$history=c$history;
    }
    if(c?$orig_pkts){
        rec$orig_pkts=c$orig_pkts;
    }
    if (c?$orig_ip_bytes){
        rec$orig_ip_bytes=c$orig_ip_bytes;
    }
    if(c?$resp_pkts){
        rec$resp_pkts=c$resp_pkts;
    }
    if (c?$resp_ip_bytes){
        rec$resp_ip_bytes=c$resp_ip_bytes;
    }
    if (c?$tunnel_parents){
        rec$tunnel_parents=c$tunnel_parents;
    }

    for ( id in wardrobe_rules ) {
        local r = wardrobe_rules[id];

        # Check protocol match
        if ( r$proto != "any" && r$proto != cat(c$proto) ) {
            next;
            }

        # Check service if set
        if ( r$service != "any" && c?$service && r$service != c$service ) next;

        # IP and port match
        if ( r$ip_src != 0.0.0.0 && r$ip_src != c$id$orig_h ) next;
        if ( r$ip_dst != 0.0.0.0 && r$ip_dst != c$id$resp_h ) next;
        if ( r$port_src != 0 && r$port_src != port_to_count(c$id$orig_p) ) next;
        if ( r$port_dst != 0 && r$port_dst != port_to_count(c$id$resp_p) ) next;

        # State match
        if ( r$state != "any" && c?$conn_state && r$state != c$conn_state ) next;

        # History match
        if ( r$history != "any" && c?$history && r$history != c$history ) next;

        # Duration
        if ( c?$duration && ( c$duration < r$min_duration || c$duration > r$max_duration ) ) next;

        # Bytes and packets
        if ( c?$orig_bytes && ( c$orig_bytes < r$min_orig_bytes || c$orig_bytes > r$max_orig_bytes ) ) next;
        if ( c?$resp_bytes && ( c$resp_bytes < r$min_resp_bytes || c$resp_bytes > r$max_resp_bytes ) ) next;

        if ( c?$orig_pkts && ( c$orig_pkts < r$min_orig_pkts || c$orig_pkts > r$max_orig_pkts ) ) next;
        if ( c?$resp_pkts && ( c$resp_pkts < r$min_resp_pkts || c$resp_pkts > r$max_resp_pkts ) ) next;
		
        if ( c?$orig_ip_bytes && ( c$orig_ip_bytes < r$min_orig_ip_bytes || c$orig_ip_bytes > r$max_orig_ip_bytes ) ) next;
        if ( c?$resp_ip_bytes && ( c$resp_ip_bytes < r$min_resp_ip_bytes || c$resp_ip_bytes > r$max_resp_ip_bytes ) ) next;

        # If all checks pass, assign label and break
        rec$label = r$label;
        break;
    }

    if ( rec$label == "none" ){
        rec$label = "benign";
    }

    if (c$id !in wardrobe) {
        Log::write(Conn_Label::LOG, rec);
        return;
    }

	#Conn::set_conn_log_data_hack(c);
	if(c?$duration){
		wardrobe[c$id]$dur_interval+=(c$duration-wardrobe[c$id]$last_dur);
	}
		
	if(c$orig_pkts>wardrobe[c$id]$last_orig_pkts && c?$orig_bytes && c$orig_bytes>=wardrobe[c$id]$last_orig){
		local resta_orig_bytes=c$orig_bytes-wardrobe[c$id]$last_orig;
		wardrobe[c$id]$orig_bytes+=resta_orig_bytes;
	
		if ( resta_orig_bytes > 0 ){
			wardrobe[c$id]$nocero_orig=wardrobe[c$id]$nocero_orig+1;
		}
	}
		
	if(c$resp_pkts>wardrobe[c$id]$last_resp_pkts && c?$resp_bytes && c$resp_bytes>=wardrobe[c$id]$last_resp){
		local resta_resp_bytes=c$resp_bytes-wardrobe[c$id]$last_resp;
		wardrobe[c$id]$resp_bytes+=resta_resp_bytes;
	
		if ( resta_resp_bytes > 0 ){
			wardrobe[c$id]$nocero_resp=wardrobe[c$id]$nocero_resp+1;
		}	
	}
		
	local sum_ori =0.0;
	for ( i in wardrobe[c$id]$orig_bytes){
		sum_ori+=wardrobe[c$id]$orig_bytes[i];
	}
	local media_origen=0.0;
	if (|wardrobe[c$id]$orig_bytes|>0){
		 media_origen=(sum_ori/|wardrobe[c$id]$orig_bytes|);

	}
	rec$orig_bytes_mean=media_origen;

	local sum_resp =0.0;
	for (i in wardrobe[c$id]$resp_bytes){
		sum_resp+=wardrobe[c$id]$resp_bytes[i];
	}
	local media_resp=0.0;
	if (|wardrobe[c$id]$resp_bytes|>0){
		 media_resp=(sum_resp/|wardrobe[c$id]$resp_bytes|);
	}
	rec$resp_bytes_mean=media_resp;
	
	local sum_des_ori =0.0;
	for (i in wardrobe[c$id]$orig_bytes){
		sum_des_ori+=((wardrobe[c$id]$orig_bytes[i]-media_origen)*(wardrobe[c$id]$orig_bytes[i]-media_origen));
	}
	if(|wardrobe[c$id]$orig_bytes|>0){
		rec$orig_bytes_std=sqrt(sum_des_ori/|wardrobe[c$id]$orig_bytes|);
	}

	local sum_des_resp =0.0;
	for (i in wardrobe[c$id]$resp_bytes){
		sum_des_resp+= ((wardrobe[c$id]$resp_bytes[i]-media_resp)*(wardrobe[c$id]$resp_bytes[i]-media_resp));
	}
	if(|wardrobe[c$id]$resp_bytes|>0){
		rec$resp_bytes_std=sqrt(sum_des_resp/|wardrobe[c$id]$resp_bytes|);
	}
		
	if (wardrobe[c$id]$nocero_orig > 0){
		rec$orig_bytes_std_nocero=sqrt(sum_des_ori/wardrobe[c$id]$nocero_orig);
		rec$orig_bytes_mean_nocero=sum_ori/wardrobe[c$id]$nocero_orig;
	}
	else{
		rec$orig_bytes_std_nocero=0.0;
		rec$orig_bytes_mean_nocero=0.0;
	}

	if (wardrobe[c$id]$nocero_resp > 0){
		rec$resp_bytes_std_nocero=sqrt(sum_des_resp/wardrobe[c$id]$nocero_resp);
		rec$resp_bytes_mean_nocero=sum_resp/wardrobe[c$id]$nocero_resp;
	}
	else{
		rec$resp_bytes_std_nocero=0.0;
		rec$resp_bytes_mean_nocero=0.0;
	}

	local orig_min=1000;
	local orig_max=0;
	for (i in wardrobe[c$id]$orig_bytes){
		if (wardrobe[c$id]$orig_bytes[i] < orig_min){
			orig_min=wardrobe[c$id]$orig_bytes[i];
		}
		if (wardrobe[c$id]$orig_bytes[i] > orig_max){
			orig_max=wardrobe[c$id]$orig_bytes[i];
		}
	}
	rec$orig_bytes_min=orig_min;
	rec$orig_bytes_max=orig_max;
		
	local resp_min=1000;
	local resp_max=0;
	for (i in wardrobe[c$id]$resp_bytes){
		if (wardrobe[c$id]$resp_bytes[i] < resp_min){
			resp_min=wardrobe[c$id]$resp_bytes[i];
		}
		if (wardrobe[c$id]$resp_bytes[i] > resp_max){
			resp_max=wardrobe[c$id]$resp_bytes[i];
		}
	}
	rec$resp_bytes_min=resp_min;
	rec$resp_bytes_max=resp_max;

	rec$orig_pkts_nocero=wardrobe[c$id]$nocero_orig;
	rec$resp_pkts_nocero=wardrobe[c$id]$nocero_resp;
	
	rec$orig_pkts_cero=c$orig_pkts-wardrobe[c$id]$nocero_orig;
	rec$resp_pkts_cero=c$resp_pkts-wardrobe[c$id]$nocero_resp;

	local sum_int =0.0;
	for ( i in wardrobe[c$id]$dur_interval){
		sum_int+=interval_to_double(wardrobe[c$id]$dur_interval[i]);
	}
	local media_int=(sum_int/|wardrobe[c$id]$dur_interval|);
	rec$time_mean=media_int;
	
	local sum_des_int =0.0;
	for (i in wardrobe[c$id]$dur_interval){
		sum_des_int+= ((interval_to_double(wardrobe[c$id]$dur_interval[i])-media_int)*(interval_to_double(wardrobe[c$id]$dur_interval[i])-media_int));
	}
	rec$time_std=sqrt(sum_des_int/|wardrobe[c$id]$dur_interval|);
	
	local time_min=10000secs;
	local time_max=0secs;
	for (i in  wardrobe[c$id]$dur_interval){
		if (wardrobe[c$id]$dur_interval[i] < time_min){
			time_min=wardrobe[c$id]$dur_interval[i];
		}
		if (wardrobe[c$id]$dur_interval[i] > time_max){
			time_max=wardrobe[c$id]$dur_interval[i];
		}
	}
	rec$time_min=time_min;
	rec$time_max=time_max;	

	local orig_sum_int =0.0;
	for ( i in wardrobe[c$id]$orig_dur_interval){
		orig_sum_int+=interval_to_double(wardrobe[c$id]$orig_dur_interval[i]);
	}
	local orig_media_int=0.0;
	if(|wardrobe[c$id]$orig_dur_interval|>0){
		orig_media_int=(orig_sum_int/|wardrobe[c$id]$orig_dur_interval|);
	}	
	rec$orig_time_mean=orig_media_int;
	
	local orig_sum_des_int =0.0;
	for (i in wardrobe[c$id]$orig_dur_interval){
		orig_sum_des_int+= ((interval_to_double(wardrobe[c$id]$orig_dur_interval[i])-orig_media_int)*(interval_to_double(wardrobe[c$id]$orig_dur_interval[i])-orig_media_int));
	}
	if(|wardrobe[c$id]$orig_dur_interval|>0){
		rec$orig_time_std=sqrt(orig_sum_des_int/|wardrobe[c$id]$orig_dur_interval|);
	}
	
	local orig_time_min=10000secs;
	local orig_time_max=0secs;
	for (i in  wardrobe[c$id]$orig_dur_interval){
		if (wardrobe[c$id]$orig_dur_interval[i] < orig_time_min){
			orig_time_min=wardrobe[c$id]$orig_dur_interval[i];
		}
		if (wardrobe[c$id]$orig_dur_interval[i] > orig_time_max){
			orig_time_max=wardrobe[c$id]$orig_dur_interval[i];
		}
	}
	rec$orig_time_min=orig_time_min;
	rec$orig_time_max=orig_time_max;	

	local resp_sum_int =0.0;
	for ( i in wardrobe[c$id]$resp_dur_interval){
		resp_sum_int+=interval_to_double(wardrobe[c$id]$resp_dur_interval[i]);
	}
	local resp_media_int=0.0;
	if(|wardrobe[c$id]$resp_dur_interval|>0){
		resp_media_int=(resp_sum_int/|wardrobe[c$id]$resp_dur_interval|);
	}
	rec$resp_time_mean=resp_media_int;
	
	local resp_sum_des_int =0.0;
	for (i in wardrobe[c$id]$resp_dur_interval){
		resp_sum_des_int+= ((interval_to_double(wardrobe[c$id]$resp_dur_interval[i])-resp_media_int)*(interval_to_double(wardrobe[c$id]$resp_dur_interval[i])-resp_media_int));
	}
	if(|wardrobe[c$id]$resp_dur_interval|>0){
		rec$resp_time_std=sqrt(resp_sum_des_int/|wardrobe[c$id]$resp_dur_interval|);
	}
	
	local resp_time_min=10000secs;
	local resp_time_max=0secs;
	for (i in  wardrobe[c$id]$resp_dur_interval){
		if (wardrobe[c$id]$resp_dur_interval[i] < resp_time_min){
			resp_time_min=wardrobe[c$id]$resp_dur_interval[i];
		}
		if (wardrobe[c$id]$resp_dur_interval[i] > resp_time_max){
			resp_time_max=wardrobe[c$id]$resp_dur_interval[i];
		}
	}
	rec$resp_time_min=resp_time_min;
	rec$resp_time_max=resp_time_max;	
	
	delete wardrobe[c$id];
	
    Log::write(Conn_Label::LOG, rec);

}
event zeek_done()
	{
	print "Goodbye, World!";
    print wardrobe_rules;
	}


