/*
 * Personal data and secret detectors, from AI Defender's detection engine.
 * Pure functions with no dependencies: the same file runs in Node.js and in the browser
 * (where it sets globalThis.AIDataGuard).
 */
(function (root) {
  'use strict';

  const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };
  const ACTION_RANK = { off: 0, log: 1, warn: 2, block: 3 };

  // ---------- validators (cut false positives) ----------
  function luhn(raw) {
    const d = raw.replace(/\D/g, '');
    if (d.length < 13 || d.length > 19) return false;
    if (!/^[3-6]/.test(d)) return false; // Amex, Visa, Mastercard, Discover, JCB…
    if (/^(\d)\1+$/.test(d)) return false;
    let sum = 0;
    let alt = false;
    for (let i = d.length - 1; i >= 0; i--) {
      let n = d.charCodeAt(i) - 48;
      if (alt) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      alt = !alt;
    }
    return sum % 10 === 0;
  }

  function ibanValid(raw) {
    const v = raw.replace(/\s/g, '').toUpperCase();
    if (v.length < 15 || v.length > 34) return false;
    const r = v.slice(4) + v.slice(0, 4);
    let rem = 0;
    for (const ch of r) {
      const chunk = ch >= 'A' && ch <= 'Z' ? String(ch.charCodeAt(0) - 55) : ch;
      for (const c of chunk) rem = (rem * 10 + (c.charCodeAt(0) - 48)) % 97;
    }
    return rem === 1;
  }

  function ipv4Valid(raw) {
    const parts = raw.split('.');
    if (parts.length !== 4) return false;
    if (!parts.every((o) => String(Number(o)) === o && Number(o) <= 255)) return false;
    return !['0.0.0.0', '127.0.0.1', '255.255.255.255'].includes(raw);
  }

  // ---------- built-in detectors (order = priority on overlap ties) ----------

  // ---------- names, addresses, companies (heuristic, no language model) ----------
  // Common first names from many regions. Names that are also everyday words or
  // places (May, Will, Mark, Grace, Jordan, Austin...) are left out here: they only
  // count after a cue such as "Dear", "Mr" or "My name is".
  const FIRST_NAMES = (
    // English / European
    'James John Robert Michael David William Richard Joseph Thomas Charles Christopher Daniel Matthew Anthony ' +
    'Donald Steven Paul Andrew Joshua Kenneth Kevin Brian George Timothy Ronald Edward Jason Jeffrey Ryan Jacob ' +
    'Gary Nicholas Eric Jonathan Stephen Larry Justin Scott Brandon Benjamin Samuel Gregory Alexander Patrick ' +
    'Jack Dennis Jerry Tyler Aaron Henry Douglas Peter Adam Nathan Zachary Walter Kyle Harold Carl Jeremy ' +
    'Keith Roger Gerald Ethan Arthur Terry Christian Sean Lawrence Austin Joe Noah Jesse Albert Bryan Billy ' +
    'Bruce Willie Jordan Dylan Alan Ralph Gabriel Roy Juan Wayne Eugene Logan Randy Louis Russell Vincent ' +
    'Philip Bobby Johnny Bradley Oliver Harry Charlie Oscar Leo Freddie Archie Alfie Theo Liam Lucas Mason ' +
    'Elijah Aiden Owen Connor Callum Jamie Rory Ewan Declan Niall Ciaran Liam Sebastian Hugo Felix Max ' +
    'Mary Patricia Jennifer Linda Elizabeth Barbara Susan Jessica Sarah Karen Lisa Nancy Betty Sandra Margaret ' +
    'Ashley Kimberly Emily Donna Michelle Carol Amanda Melissa Deborah Stephanie Rebecca Sharon Laura Cynthia ' +
    'Amy Kathleen Angela Shirley Brenda Emma Anna Pamela Nicole Samantha Katherine Christine Helen Debra Rachel ' +
    'Carolyn Janet Maria Catherine Heather Diane Olivia Julie Joyce Victoria Kelly Christina Lauren Joan Evelyn ' +
    'Judith Andrea Hannah Megan Cheryl Jacqueline Martha Madison Teresa Gloria Sara Janice Ann Kathryn Abigail ' +
    'Sophia Frances Jean Alice Judy Isabella Julia Denise Amber Doris Marilyn Danielle Beverly Theresa Diana ' +
    'Natalie Brittany Charlotte Marie Kayla Alexis Lori Ava Mia Amelia Isla Poppy Freya Ella Lily Chloe Zoe ' +
    'Sophie Lucy Ellie Jessica Holly Georgia Niamh Siobhan Aoife Ciara Fiona Eilidh Kirsty ' +
    'Hans Klaus Jurgen Stefan Andreas Thomas Wolfgang Michael Lukas Jonas Leon Finn Paul Felix Moritz Tobias ' +
    'Ursula Petra Sabine Monika Claudia Anja Katrin Lena Leonie Johanna Franziska ' +
    'Pierre Jean Jacques Michel Philippe Alain Nicolas Francois Antoine Julien Mathieu Camille Manon Chloe ' +
    'Isabelle Nathalie Sylvie Celine Amelie Margaux ' +
    'Giuseppe Giovanni Antonio Mario Luigi Francesco Marco Alessandro Matteo Lorenzo Andrea Luca Giulia ' +
    'Francesca Chiara Sofia Martina Alessia Valentina Elena ' +
    'Jose Luis Carlos Javier Miguel Alejandro Diego Pablo Sergio Jorge Fernando Ricardo Eduardo Raul Pedro ' +
    'Manuel Rafael Mateo Santiago Sebastian Gabriela Lucia Carmen Isabel Ana Paula Valeria Camila Daniela ' +
    'Ximena Fernanda Mariana Guadalupe Rosa Pilar Beatriz ' +
    'Joao Tiago Rodrigo Goncalo Inês Joana Beatriz ' +
    'Ivan Dmitri Dmitry Sergei Sergey Alexei Alexey Mikhail Nikolai Vladimir Andrei Pavel Igor Yuri Oleg ' +
    'Olga Natasha Natalia Tatiana Svetlana Irina Ekaterina Anastasia Yulia Marina Ksenia Piotr Pawel Krzysztof ' +
    'Tomasz Agnieszka Katarzyna Malgorzata Jan Jakub Lars Anders Erik Nils Sven Bjorn Ingrid Astrid Sigrid ' +
    'Freja Annika Pieter Jeroen Bram Sanne Femke Dimitris Nikos Giorgos Eleni Katerina ' +
    // South Asian
    'Muhammad Mohammad Mohammed Mohamed Ahmed Ahmad Ali Hassan Hussain Husain Imran Kamran Usman Umar Omar Bilal ' +
    'Hamza Zain Zaid Saad Faisal Fahad Asad Junaid Waqas Adnan Rizwan Irfan Salman Shahid Tariq Naveed Nadeem ' +
    'Arif Asif Atif Kashif Khalid Rashid Sajid Majid Wajid Abdullah Abdul Rahman Rehman Haris Hasan Talha Ahsan ' +
    'Danish Fawad Shoaib Shahzad Babar Waseem Zeeshan Azhar Javed Pervez Iqbal Qasim Yasir Noman Owais Uzair ' +
    'Fatima Ayesha Aisha Zainab Maryam Sana Hina Amna Sara Saima Nadia Rabia Mahnoor Iqra Hira Mehwish Sadia ' +
    'Bushra Asma Samina Shazia Uzma Farah Nida Anam Aliya Alina Areeba Kinza Laiba Noor Zara Zoya Khadija ' +
    'Rahul Amit Ankit Rohit Vikram Arjun Aditya Rajesh Suresh Ramesh Mahesh Sanjay Vijay Ajay Anil Sunil ' +
    'Deepak Manoj Pradeep Sandeep Rakesh Ravi Krishna Siddharth Varun Karan Nikhil Gaurav Saurabh Vivek ' +
    'Abhishek Akash Harsh Ishaan Aarav Vihaan Rohan Pranav Kunal Tushar Yash Priya Pooja Neha Anjali Divya ' +
    'Sneha Kavya Shreya Ananya Aditi Riya Isha Nisha Swati Shruti Meera Lakshmi Sunita Anita Kavita Rekha ' +
    'Deepika Aishwarya Simran Harpreet Gurpreet Manpreet Jaspreet Navjot Rajinder Sukhwinder ' +
    'Rahim Karim Tanvir Sakib Shakib Nusrat Farhana Taslima Rubina Ruksana ' +
    // Arabic / Persian / Turkish
    'Youssef Yousef Yusuf Ibrahim Ismail Mustafa Mostafa Mahmoud Mahmood Samir Tarek Walid Karim Nabil Hisham ' +
    'Amr Hamed Hamid Saeed Said Salim Sami Majed Fares Rami Ziad Layla Leila Mariam Nour Huda Rania Dina ' +
    'Yasmin Yasmine Salma Hanan Lina Reem Amira Samira Mona Ahmet Mehmet Mustafa Emre Burak Murat Can Cem ' +
    'Oguz Elif Zeynep Ayse Fatma Emine Merve Reza Ali Mehdi Hossein Amir Arash Dariush Parisa Shirin Neda ' +
    'Maryam Fatemeh Zahra ' +
    // African
    'Kwame Kofi Kojo Kwabena Yaw Ama Akosua Abena Chinedu Chukwuemeka Emeka Obinna Ikechukwu Ngozi Chiamaka ' +
    'Adaeze Oluwaseun Olumide Babatunde Tunde Ayodele Folake Funmilayo Yetunde Musa Abubakar Aminu Halima ' +
    'Thabo Sipho Themba Lerato Nomvula Zanele Tendai Tafadzwa Wanjiru Wambui Kamau Otieno Ochieng Achieng ' +
    'Amani Baraka Juma Neema Abebe Tesfaye Dawit Selam Mekdes ' +
    // East / Southeast Asian
    'Wei Jie Hao Jun Ming Lei Yan Jing Ying Xiaoming Xiaoli Zhiwei Haoran Yuxuan Zihan Hiroshi Takashi ' +
    'Kenji Satoshi Yuki Haruto Sota Ren Akira Daisuke Kenta Naoki Yuko Yoko Keiko Sakura Haruka Aiko Yui Hina ' +
    'Minjun Jiho Seojun Hyun Jisoo Jiwoo Seoyeon Minji Soyeon Hyejin Eunji Nguyen Minh Tuan Huong Lan Linh ' +
    'Thao Trang Somchai Somsak Nattapong Siriporn Kanya Budi Agus Dewi Siti Putri Rizky Juan Jose Mark Joseph ' +
    // more English
    'Ben Tom Dan Sam Alex Chris Mike Matt Nick Steve Tony Jim Bob Rob Ted Fred Greg Jeff Pete Phil Andy ' +
    'Danny Tommy Jimmy Kate Katie Jenny Becky Beth Meg Liz Ellen Jane Claire Clare Emily Hannah Rachel Nina ' +
    'Tina Laura Kelly Wendy Tracy Stacy Lucas Isaac Caleb Luke Levi Ezra Asher Carter Wyatt Grayson Hudson ' +
    'Lincoln Easton Nolan Brooklyn Aubrey Hailey Riley Kaylee Avery Peyton Mackenzie Addison Natalia Naomi ' +
    'Eleanor Violet Stella Hazel Aurora Scarlett Penelope Layla Nora Audrey Claudia Vanessa Monica Erica'
  ).split(/\s+/).filter(Boolean);

  // Never treated as a first name without a cue, even when listed above.
  const AMBIGUOUS_NAMES = new Set(('May June April August Will Grace Hope Faith Joy Bill Mark Rose Summer Iris ' +
    'Pat Sue Dawn Penny Ruby Amber Jack Frank Rich Guy Chase Hunter Wade Gene Grant Earl Dean Miles Sterling ' +
    'Max Ray Angel Christian Holly Ivy Sky Victoria Charlotte Madison Austin Jordan Georgia Sydney Chelsea ' +
    'Dallas Florence Paris Lincoln Brooklyn Phoenix Savannah Carter Hudson Avery Riley Can Said Sami Hina Ren ' +
    'Lan Agus Mona Reza Lena Jean Ann Marie Paula Elena Carmen Rosa Noor Hasan Hassan Hope Sana Danish ' +
    'Nadia Salim Amir Victor Dina Mark Joseph Juan Jose Lucas Isaac Luke Levi Ben Tom Dan Sam Alex ' +
    'Nick Rob Ted Phil Andy Beth Meg Liz Claire Nina Tina Wendy Lily Hazel Violet Stella Aurora Scarlett ' +
    'Nora Penelope Naomi Brittany Harper Easton Nolan Isla Poppy Ella Zoe Mia Ava Leo Theo Finn Oscar Felix ' +
    'Hugo Owen Logan Wayne Roy Louis Bobby Johnny Billy Willie Carl Terry Larry Jerry Gary Albert Bruce Arthur ' +
    'Harold Walter Henry Douglas Dennis Patrick Vincent Russell Philip Eugene Ralph Gabriel Noah Jesse Kyle ' +
    'Owen Jamie Rory Ewan').split(/\s+/));
  // Victoria etc. are both names and places; keeping them cue-only trades recall for fewer false alarms.

  // Words that end a name match as "not a person" (organisations, places, roles, products).
  const NAME_STOPWORDS = new Set(('Street St Road Rd Avenue Ave Lane Ln Drive Dr Court Ct Way Place Square ' +
    'Inc Ltd LLC LLP Corp Corporation Company Co Group Holdings Limited PLC GmbH Pvt Partners Associates ' +
    'Team Teams Support Service Services Success Care Desk Help Helpdesk Sales Marketing Finance Legal HR ' +
    'Operations Ops Department Dept Office Management Admin Administrator Admins Staff Board Committee ' +
    'University College School Academy Institute Hospital Clinic Bank Foundation Trust Fund Center Centre ' +
    'Park Airport Station Hotel Mall Market Museum Church Mosque Temple Bridge River Lake Mountain City ' +
    'County State Province Region District Valley Beach Island Islands Tower Building Hall House ' +
    'Monday Tuesday Wednesday Thursday Friday Saturday Sunday January February March April May June July ' +
    'August September October November December Day Night Morning Evening Week Month Year ' +
    'The A An And Or Of For To In On At By With From This That These Those All Everyone Everybody Folks ' +
    'There Here Friend Friends Guys Sir Madam Mam Customer Customers Client Clients User Users Member Members ' +
    'Valued Colleague Colleagues Manager Managers Team Hiring Recruiter Applicant Candidate Partner ' +
    'Name Names Number ID Details Data Info Information Account Accounts Portal Feedback Experience Relations ' +
    'World Universe Claude ChatGPT GPT Gemini Copilot Siri Alexa Bard Assistant Bot AI API SDK App Apps ' +
    'Pro Plus Max Mini Ultra Edition Version Update Release Beta Studio Cloud Labs Lab Tech Technologies ' +
    'Systems Software Solutions Network Networks Media News Times Post Journal Magazine Review Press ' +
    'Prize Award Awards Cup League Club FC United Act Law Bill Policy Report Plan Project Program Programme ' +
    'Model Models Code Test Tests Demo Example Sample Template Default None Null True False Yes No OK Okay ' +
    'Please Thanks Thank Hello Hi Hey Dear Regards Best Cheers Sincerely Mr Mrs Ms Miss Dr Prof').split(/\s+/));

  function nameTokens(value) {
    return value.split(/[\s,]+/).filter(Boolean).filter((t) => !/^(van|von|de|da|del|der|bin|bint|al|el|ul|di|du|le|la)$/.test(t));
  }

  // group 1: after a title (Mr, Dr...), group 2: strong cue (Dear, my name is, Name:),
  // group 3: weak cue (Hi, customer, patient...), group 4: known first name + surname.
  function personValid(value, g) {
    const t = nameTokens(value);
    if (!t.length) return false;
    if (t.some((w) => NAME_STOPWORDS.has(w) || NAME_STOPWORDS.has(w.replace(/[.'’]+$/, '')))) return false;
    if (g === 3) return FIRST_NAMES_SET.has(t[0]);
    if (g === 4) return FIRST_NAMES_SET.has(t[0]) && !AMBIGUOUS_NAMES.has(t[0]) && t.length >= 2;
    return true;
  }
  const FIRST_NAMES_SET = new Set(FIRST_NAMES);
  const NAME_TOKEN = "(?:(?:al|el)-)?(?:Mc|Mac|O['’]|D['’])?[A-Z][a-z]+(?:-[A-Z][a-z]+)?";
  const NAME_PARTICLE = '(?:(?:van|von|de|da|del|der|bin|bint|al|el|ul|di|du|le|la)[ \\t]+){0,2}';
  const FULL_NAME = NAME_TOKEN + '(?:[ \\t]+' + NAME_PARTICLE + NAME_TOKEN + '){0,2}';
  const PERSON_PATTERN =
    '\\b(?:Mr|Mrs|Ms|Miss|Mx|Dr|Prof|Professor|Sir|Dame|Mister|Madam|Madame|Sheikh|Syed|Begum|Herr|Frau|Mme|Mlle)\\.?[ \\t]+(' + FULL_NAME + ')' +
    '|\\b(?:[Mm]y name is|[Mm]y name\'s|[Nn]ame[ \\t]*:|NAME[ \\t]*:|[Dd]ear|DEAR|[Ss]igned(?: by)?[ \\t]*:?|[Aa]ttn\\.?[ \\t]*:?|[Aa]ttention[ \\t]*:|' +
      '(?:[Kk]ind |[Bb]est |[Ww]arm )?[Rr]egards,?[ \\t]*\\r?\\n|[Ss]incerely,?[ \\t]*\\r?\\n|[Cc]heers,?[ \\t]*\\r?\\n|[Tt]hanks,?[ \\t]*\\r?\\n|[Bb]est,[ \\t]*\\r?\\n)[ \\t]*(' + FULL_NAME + ')' +
    '|\\b(?:[Hh]i|[Hh]ello|[Hh]ey|[Cc]ustomer|[Cc]lient|[Pp]atient|[Ee]mployee|[Tt]enant|[Aa]pplicant|[Cc]andidate|[Ss]tudent|' +
      '[Pp]assenger|[Gg]uest|[Cc]olleague|[Mm]ember|[Cc]ontact|[Cc]c|CC|[Ff]rom|[Tt]o)[ \\t]*[,:]?[ \\t]+(' + FULL_NAME + ')' +
    '|\\b((?:' + FIRST_NAMES.filter((n) => !AMBIGUOUS_NAMES.has(n)).sort((a, b) => b.length - a.length).join('|') +
      ')(?:[ \\t]+' + NAME_PARTICLE + NAME_TOKEN + '){1,2})(?![A-Za-z])';

  const STREET_SUFFIX = 'Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|Terrace|Ter|' +
    'Circle|Cir|Highway|Hwy|Parkway|Pkwy|Square|Sq|Trail|Trl|Close|Crescent|Cres|Grove|Gardens|Row|Mews|Walk|Plaza';
  const US_STATES = 'AL|AK|AZ|AR|CA|CO|CT|DE|DC|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|' +
    'NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY';
  const UK_POSTCODE = '[A-Z]{1,2}\\d[A-Z\\d]?[ \\t]+\\d[A-Z]{2}';
  const ADDRESS_PATTERN =
    // 1: number + street name + suffix, optional unit, city, state + ZIP or UK postcode
    '\\b(\\d{1,6}[A-Za-z]?(?:[ \\t]+(?:[A-Z][A-Za-z\'.-]*|\\d+(?:st|nd|rd|th))){1,4}[ \\t]+(?:' + STREET_SUFFIX + ')\\.?' +
      '(?:,?[ \\t]+(?:Apt|Apartment|Suite|Ste|Unit|Flat|Floor|Fl|#)\\.?[ \\t]*[A-Za-z0-9-]+)?' +
      '(?:,[ \\t]*[A-Z][a-z]+(?:[ \\t]+[A-Z][a-z]+){0,2})?' +
      '(?:,?[ \\t]+(?:' + US_STATES + ')[ \\t]+\\d{5}(?:-\\d{4})?|,?[ \\t]+' + UK_POSTCODE + ')?)(?![A-Za-z0-9])' +
    // 2: City, ST 12345
    '|\\b([A-Z][a-z]+(?:[ \\t]+[A-Z][a-z]+){0,2},[ \\t]*(?:' + US_STATES + ')[ \\t]+\\d{5}(?:-\\d{4})?)\\b' +
    // 3: UK postcode on its own
    '|\\b(' + UK_POSTCODE + ')\\b' +
    // 4: House / Flat / Plot No. 12, Street 5, Sector F-7/2, Islamabad (checked for a road word)
    '|\\b((?:House|Flat|Plot|Apartment|Apt|Shop|Office|Villa|Bungalow)[ \\t]*(?:No\\.?|#)?[ \\t]*\\d+[A-Za-z]?' +
      '(?:(?:[ \\t]*,[ \\t]*|[ \\t]+)[A-Z0-9](?:[A-Za-z0-9\'./-]*[A-Za-z0-9])?){1,10})' +
    // 5: P.O. Box
    '|\\b([Pp]\\.?[ \\t]?[Oo]\\.?[ \\t]?[Bb]ox[ \\t]+\\d+)\\b' +
    // 6: German / Austrian / Swiss style: Hauptstraße 5, 10115 Berlin
    '|(?<![A-Za-zÄÖÜäöüß])([A-ZÄÖÜ][a-zäöüß]+(?:straße|strasse|str\\.|weg|platz|gasse|allee|ring|damm)[ \\t]+\\d+[a-z]?' +
      '(?:,[ \\t]*\\d{4,5}[ \\t]+[A-ZÄÖÜ][a-zäöüß]+)?)';

  function addressValid(value, g) {
    if (g === 4) return /\b(?:Street|St|Road|Rd|Block|Sector|Phase|Town|Colony|Society|Lane|Avenue|Ave|Gali|Mohalla|Nagar|Chowk|Bazar|Bazaar|Scheme|Estate|Floor|Tower|Building|Village)\b/.test(value);
    return true;
  }

  const COMPANY_PATTERN =
    "\\b(?!(?:The|A|An|Our|Your|My|Their|His|Her|Its|We|And|Or|But|So|Then|Yesterday|Today|Please|Hi|Hello|Dear|From|To|At|For|With|By|In|On|Contact|Call|Email|Ask|Use|Join|Visit|Pay|Paid|Invoice|Bill)[ \\t])([A-Z][A-Za-z0-9&'-]*(?:[ \\t]+(?:[A-Z][A-Za-z0-9&'-]*|&|and|of)){0,4}[ \\t]+" +
    '(?:Inc|Incorporated|Ltd|LLC|LLP|GmbH|Corp|Corporation|PLC|Plc|Pvt(?:[ \\t]+Ltd)?|Limited|Co|AG|SA|BV|Pty(?:[ \\t]+Ltd)?|SARL|SpA|KK)\\.?)(?![A-Za-z])';
  function companyValid(value) {
    return !/^(?:Inc|Ltd|LLC|Corp|Co)\b/.test(value);
  }


  const DETECTORS = [
    { id: 'private_key', label: 'Private key', category: 'Secrets', severity: 'critical',
      pattern: '-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\\s\\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|$)', flags: 'g' },
    { id: 'aws_access_key', label: 'AWS access key', category: 'Secrets', severity: 'critical',
      pattern: '\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b', flags: 'g' },
    { id: 'anthropic_key', label: 'Anthropic API key', category: 'Secrets', severity: 'critical',
      pattern: '\\bsk-ant-[A-Za-z0-9_-]{20,}', flags: 'g' },
    { id: 'openai_key', label: 'OpenAI API key', category: 'Secrets', severity: 'critical',
      pattern: '\\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}', flags: 'g' },
    { id: 'github_token', label: 'GitHub token', category: 'Secrets', severity: 'critical',
      pattern: '\\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})', flags: 'g' },
    { id: 'slack_token', label: 'Slack token', category: 'Secrets', severity: 'critical',
      pattern: '\\bxox[abposr]-[A-Za-z0-9-]{10,}', flags: 'g' },
    { id: 'stripe_key', label: 'Stripe live key', category: 'Secrets', severity: 'critical',
      pattern: '\\b(?:sk|rk)_live_[0-9A-Za-z]{20,}', flags: 'g' },
    { id: 'google_api_key', label: 'Google API key', category: 'Secrets', severity: 'critical',
      pattern: '\\bAIza[0-9A-Za-z_-]{35}', flags: 'g' },
    { id: 'connection_string', label: 'Database URL with password', category: 'Secrets', severity: 'critical',
      pattern: '\\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|redis|rediss|amqps?|mssql|sqlserver)://[^\\s:@/]+:[^\\s@/]+@[^\\s"\'<>]+', flags: 'gi' },
    { id: 'jwt', label: 'JWT / session token', category: 'Secrets', severity: 'high',
      pattern: '\\beyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}', flags: 'g' },
    { id: 'password_assignment', label: 'Password or secret value', category: 'Secrets', severity: 'high',
      // Only the value (group 1) is flagged and redacted, not the key name.
      pattern: '\\b(?:password|passwd|pwd|pass|secret|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token)\\b["\']?\\s*[:=]\\s*["\']?([^\\s"\'`,;]{6,})',
      flags: 'gi', group: 1 },
    { id: 'credit_card', label: 'Payment card number', category: 'Financial', severity: 'critical',
      pattern: '\\b(?:\\d[ -]?){12,18}\\d\\b', flags: 'g', validate: luhn },
    { id: 'iban', label: 'Bank account (IBAN)', category: 'Financial', severity: 'high',
      pattern: '\\b[A-Z]{2}\\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\\b', flags: 'g', validate: ibanValid },
    { id: 'us_ssn', label: 'US Social Security number', category: 'Personal data', severity: 'high',
      pattern: '\\b(?!000|666|9\\d\\d)\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4}\\b', flags: 'g' },
    { id: 'email', label: 'Email address', category: 'Personal data', severity: 'medium',
      pattern: '\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b', flags: 'g' },
    { id: 'phone', label: 'Phone number', category: 'Personal data', severity: 'medium',
      pattern: '(?<![\\w+])\\+\\d{1,3}[\\s.-]?\\(?\\d{1,4}\\)?(?:[\\s.-]?\\d{2,4}){2,4}(?!\\w)', flags: 'g' },
    { id: 'ip_address', label: 'IP address', category: 'Infrastructure', severity: 'low',
      pattern: '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b', flags: 'g', validate: ipv4Valid },
    { id: 'person_name', label: 'Person name', category: 'Personal data', severity: 'medium',
      pattern: PERSON_PATTERN, flags: 'g', group: [1, 2, 3, 4], validate: personValid, redactTag: 'PERSON' },
    { id: 'street_address', label: 'Postal address', category: 'Personal data', severity: 'medium',
      pattern: ADDRESS_PATTERN, flags: 'g', group: [1, 2, 3, 4, 5, 6], validate: addressValid, redactTag: 'ADDRESS' },
    { id: 'company_name', label: 'Company name', category: 'Business', severity: 'low',
      pattern: COMPANY_PATTERN, flags: 'g', group: 1, validate: companyValid, redactTag: 'COMPANY' },
  ];

  const SENSITIVE_FILE_RE =
    /(^|[\\/])(\.env(\.[\w.-]+)?|id_(rsa|dsa|ecdsa|ed25519)|[^\\/]*\.(pem|key|p12|pfx|jks|keystore|kdbx|ovpn|ppk)|credentials(\.json|\.csv)?|secrets?\.(json|ya?ml|txt|env)|\.npmrc|\.pypirc|\.netrc|\.pgpass|\.htpasswd|service[-_]?account[^\\/]*\.json)$/i;

  const TEXT_FILE_RE =
    /\.(txt|csv|tsv|json|jsonl|md|log|env|ya?ml|xml|sql|js|mjs|cjs|ts|tsx|jsx|py|java|kt|go|rb|php|cs|c|cc|cpp|h|hpp|rs|swift|sh|bash|zsh|ps1|ini|conf|cfg|toml|properties|html?|css|scss|vue|svelte|tf|tfvars|dockerfile)$/i;

  function escapeRegExp(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function buildDetectors(policy) {
    const p = policy || {};
    const enabled = p.detectors || {};
    const list = DETECTORS.filter((d) => enabled[d.id] !== false).map((d) => Object.assign({}, d));

    (p.customKeywords || [])
      .map((k) => String(k).trim())
      .filter(Boolean)
      .forEach((kw, i) => {
        list.push({
          id: 'keyword_' + i, label: 'Confidential term "' + kw + '"', category: 'Company confidential',
          severity: p.customKeywordSeverity || 'high',
          pattern: '(?<![\\p{L}\\p{N}_])' + escapeRegExp(kw) + '(?![\\p{L}\\p{N}_])', flags: 'giu', redactTag: 'CONFIDENTIAL',
        });
      });

    (p.customPatterns || []).forEach((cp, i) => {
      if (!cp || !cp.pattern) return;
      try {
        new RegExp(cp.pattern, 'g');
      } catch (e) {
        return; // ignore invalid admin regex rather than break scanning
      }
      list.push({
        id: 'custom_' + i, label: cp.label || 'Custom pattern', category: 'Company confidential',
        severity: SEVERITY_RANK[cp.severity] ? cp.severity : 'high',
        pattern: cp.pattern, flags: 'g' + (cp.caseSensitive ? '' : 'i'), redactTag: 'CONFIDENTIAL',
      });
    });
    return list;
  }

  const MAX_FINDINGS = 500;

  /** Scan text and return non-overlapping findings. */
  function scan(text, policy) {
    if (!text || typeof text !== 'string') return [];
    const detectors = buildDetectors(policy);
    const raw = [];
    detectors.forEach((d, priority) => {
      const flags = d.flags.includes('d') ? d.flags : d.flags + 'd';
      const re = new RegExp(d.pattern, flags);
      let count = 0;
      for (const m of text.matchAll(re)) {
        if (m[0].length === 0) continue;
        // group: one capture group, or a list (the first one that matched is used)
        const g = Array.isArray(d.group) ? d.group.find((i) => m[i] != null) : d.group || 0;
        if (g == null || m[g] == null) continue;
        const value = m[g];
        if (d.validate && !d.validate(value, g)) continue;
        const [start, end] = m.indices[g];
        raw.push({ id: d.id, label: d.label, category: d.category, severity: d.severity,
          redactTag: d.redactTag || d.id.toUpperCase(), start, end, value, priority });
        if (++count >= MAX_FINDINGS) break;
      }
    });

    // Resolve overlaps: higher severity, then longer match, then detector priority.
    raw.sort((a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      (b.end - b.start) - (a.end - a.start) ||
      a.priority - b.priority);
    const kept = [];
    for (const f of raw) {
      if (!kept.some((k) => f.start < k.end && k.start < f.end)) kept.push(f);
    }
    kept.sort((a, b) => a.start - b.start);

    // Bulk personal data: many contacts in one paste is a data export, not a question.
    const threshold = (policy && policy.bulkThreshold) || 10;
    const pii = kept.filter((f) => f.category === 'Personal data').length;
    if (pii >= threshold) {
      kept.unshift({ id: 'bulk_pii', label: 'Bulk personal data (' + pii + ' records)', category: 'Personal data',
        severity: 'critical', redactTag: 'BULK_PII', start: -1, end: -1, value: '' });
    }
    return kept;
  }

  /** Replace every finding with a [REDACTED:TYPE] tag. */
  function redact(text, findings) {
    const spans = findings.filter((f) => f.start >= 0).sort((a, b) => b.start - a.start);
    let out = text;
    for (const f of spans) {
      out = out.slice(0, f.start) + '[REDACTED:' + f.redactTag + ']' + out.slice(f.end);
    }
    return out;
  }

  /** Masked preview that is safe to show and to log (never the full value). */
  function mask(value) {
    const s = String(value || '').replace(/\s+/g, ' ').trim();
    if (!s) return '';
    if (s.startsWith('-----BEGIN')) return s.slice(0, s.indexOf('KEY-----') + 8) + ' …';
    if (s.length <= 6) return '•'.repeat(s.length);
    const head = Math.min(4, Math.floor(s.length / 4));
    return s.slice(0, head) + '•••••' + s.slice(-2);
  }

  /** The strongest action the policy demands for these findings. */
  function decide(findings, policy) {
    const actions = (policy && policy.actions) || {};
    let best = 'off';
    for (const f of findings) {
      const a = actions[f.severity] || 'off';
      if (ACTION_RANK[a] > ACTION_RANK[best]) best = a;
    }
    if (best === 'warn' && policy && policy.allowUserOverride === false) best = 'block';
    return best;
  }

  function maxSeverity(findings) {
    let best = null;
    for (const f of findings) if (!best || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) best = f.severity;
    return best;
  }

  /** Group findings into a loggable summary that contains no raw values. */
  function summarize(findings) {
    const groups = new Map();
    for (const f of findings) {
      const key = f.label;
      if (!groups.has(key)) groups.set(key, { type: f.id, label: f.label, category: f.category, severity: f.severity, count: 0, sample: mask(f.value) });
      groups.get(key).count++;
    }
    return [...groups.values()].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  }

  function isSensitiveFileName(name) {
    return SENSITIVE_FILE_RE.test(name || '');
  }

  function isTextFileName(name) {
    return TEXT_FILE_RE.test(name || '') || /(^|[\\/])\.env(\.[\w.-]+)?$/i.test(name || '');
  }

  const api = { DETECTORS, SEVERITY_RANK, ACTION_RANK, scan, redact, mask, decide, maxSeverity, summarize,
    isSensitiveFileName, isTextFileName, luhn, ibanValid };
  root.AIDataGuard = Object.assign(root.AIDataGuard || {}, api);
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
